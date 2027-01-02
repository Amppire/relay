package app

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/go-chi/chi/v5"
	chiMiddleware "github.com/go-chi/chi/v5/middleware"
	"github.com/relay/relay/internal/core/services"
	"github.com/relay/relay/internal/http/handlers"
	"github.com/relay/relay/internal/http/middleware"
	"github.com/relay/relay/internal/platform/analytics"
	"github.com/relay/relay/internal/platform/cache"
	"github.com/relay/relay/internal/platform/db"
	"github.com/relay/relay/internal/platform/mailer"
	"github.com/relay/relay/internal/platform/security"
	"github.com/relay/relay/internal/platform/storage"
	"github.com/relay/relay/internal/platform/telemetry"
)

type Config struct {
	Port           string
	DBPath         string
	DefaultBaseURL string
}

func RunServer(cfg Config) error {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	if cfg.Port == "" {
		cfg.Port = "8080"
	}
	if cfg.DBPath == "" {
		cfg.DBPath = "relay.db"
	}
	if cfg.DefaultBaseURL == "" {
		cfg.DefaultBaseURL = fmt.Sprintf("http://localhost:%s", cfg.Port)
	}

	repo, err := db.NewRepository(cfg.DBPath)
	if err != nil {
		return fmt.Errorf("init db repository: %w", err)
	}
	defer repo.Close()

	memCache := cache.NewMemoryCache()
	analyticsWorker := analytics.NewAsyncBuffer(repo, 5000, 50, 1*time.Second, logger)
	defer analyticsWorker.Close()

	policyService := services.NewPolicyService(repo, nil)
	policyService.SetCache(memCache)
	linkService := services.NewLinkService(repo, policyService, memCache, analyticsWorker, cfg.DefaultBaseURL)
	pasteService := services.NewPasteService(repo, cfg.DefaultBaseURL)
	secretService := services.NewSecretService(repo, cfg.DefaultBaseURL)
	authService := services.NewAuthService(repo)
	auditService := services.NewAuditService(repo)
	sessionService := services.NewSessionService(repo)
	sessionService.SetMailer(mailer.NewMailerFromEnv(logger), cfg.DefaultBaseURL)
	if v := strings.ToLower(strings.TrimSpace(os.Getenv("RELAY_REQUIRE_EMAIL_VERIFICATION"))); v == "true" || v == "1" {
		sessionService.SetRequireEmailVerification(true)
	}

	objectStore, err := storage.NewObjectStoreFromEnv("data/storage")
	if err != nil {
		return fmt.Errorf("init object store: %w", err)
	}
	fileService := services.NewFileService(repo, objectStore, cfg.DefaultBaseURL)
	requestService := services.NewRequestService(repo, cfg.DefaultBaseURL)
	webhookDispatcher := services.NewWebhookDispatcher(repo)

	authMw := middleware.NewAuthMiddleware(authService)
	sessionMw := middleware.NewSessionMiddleware(sessionService)
	apiHandler := handlers.NewAPIHandler(
		linkService, pasteService, secretService, policyService,
		fileService, requestService, webhookDispatcher,
		authService, auditService, sessionService,
	)
	apiHandler.SetOIDCService(services.NewOIDCServiceFromEnv())
	apiHandler.SetWorkspaceService(services.NewWorkspaceService(repo))

	r := chi.NewRouter()
	r.Use(security.PreservePeerIP)
	r.Use(telemetry.DefaultMetrics.Middleware)
	r.Use(chiMiddleware.RequestID)
	r.Use(chiMiddleware.RealIP)
	r.Use(chiMiddleware.Recoverer)
	r.Use(security.CORSMiddleware)
	r.Use(security.SecurityHeadersMiddleware)
	r.Use(sessionMw.LoadSession)

	// Health probes & Prometheus Metrics
	r.Get("/health/live", apiHandler.HealthLive)
	r.Get("/health/ready", apiHandler.HealthReady)
	r.Get("/metrics", telemetry.DefaultMetrics.Handler())

	loginLimiter := security.NewRateLimiter(15, 1*time.Minute)
	registerLimiter := security.NewRateLimiter(10, 1*time.Minute)

	// API routes
	r.Route("/api/v1", func(r chi.Router) {
		r.Use(authMw.OptionalAuth)
		r.Use(sessionMw.CSRFProtection)

		// Session auth endpoints with rate limiting
		r.With(registerLimiter.Middleware).Post("/auth/register", apiHandler.Register)
		r.With(loginLimiter.Middleware).Post("/auth/login", apiHandler.Login)
		r.Post("/auth/logout", apiHandler.Logout)
		r.Get("/auth/me", apiHandler.Me)
		r.With(loginLimiter.Middleware).Get("/auth/verify-email", apiHandler.VerifyEmail)
		r.With(loginLimiter.Middleware).Post("/auth/verify-email", apiHandler.VerifyEmail)
		r.With(registerLimiter.Middleware).Post("/auth/resend-verification", apiHandler.ResendVerification)

		// OIDC / SSO endpoints
		r.Get("/auth/oidc/providers", apiHandler.ListOIDCProviders)
		r.With(loginLimiter.Middleware).Get("/auth/oidc/{provider}/login", apiHandler.OIDCLogin)
		r.With(loginLimiter.Middleware).Get("/auth/oidc/{provider}/callback", apiHandler.OIDCCallback)

		// Link creation & management
		r.With(authMw.RequireScope("link:read")).Get("/links", apiHandler.ListLinks)
		r.Post("/links", apiHandler.CreateLink)
		r.With(authMw.RequireScope("link:read")).Get("/links/{id}", apiHandler.GetLink)
		r.With(authMw.RequireScope("link:write")).Patch("/links/{id}", apiHandler.UpdateLink)
		r.With(authMw.RequireScope("link:read")).Get("/links/{id}/stats", apiHandler.GetLinkStats)
		r.With(authMw.RequireScope("link:write")).Delete("/links/{id}", apiHandler.DeleteLink)

		// Paste creation
		r.Post("/pastes", apiHandler.CreatePaste)

		// Zero-knowledge secret creation & payload burn
		r.Post("/secrets", apiHandler.CreateSecret)
		r.Get("/secrets/{slug}", apiHandler.GetSecretPayload)

		// Encrypted Files & Asymmetric Requests
		r.Post("/files", apiHandler.UploadFile)
		r.Post("/requests", apiHandler.CreateRequestPortal)
		r.Get("/requests/{slug}", apiHandler.GetRequestPortal)
		r.Post("/requests/{slug}/fulfill", apiHandler.FulfillRequest)

		// Access Policies & Webhooks
		r.With(authMw.RequireScope("policy:write")).Post("/policies", apiHandler.CreatePolicy)
		r.With(authMw.RequireScope("policy:read")).Get("/policies", apiHandler.ListPolicies)
		r.With(authMw.RequireScope("policy:write")).Delete("/policies/{id}", apiHandler.DeletePolicy)
		r.With(authMw.RequireScope("webhook:write")).Post("/webhooks", apiHandler.CreateWebhook)
		r.With(authMw.RequireScope("webhook:read")).Get("/webhooks", apiHandler.ListWebhooks)
		r.With(authMw.RequireScope("webhook:write")).Delete("/webhooks/{id}", apiHandler.DeleteWebhook)

		// API Keys management
		r.With(authMw.RequireScope("api_key:read")).Get("/api-keys", apiHandler.ListAPIKeys)
		r.With(authMw.RequireScope("api_key:write")).Post("/api-keys", apiHandler.CreateAPIKey)
		r.With(authMw.RequireScope("api_key:write")).Delete("/api-keys/{id}", apiHandler.RevokeAPIKey)

		// Audit logs
		r.With(authMw.RequireScope("audit:read")).Get("/audit", apiHandler.ListAuditLogs)

		// Workspace members & custom domains
		r.With(authMw.RequireScope("workspace:read")).Get("/workspace/members", apiHandler.ListWorkspaceMembers)
		r.With(authMw.RequireScope("workspace:write")).Post("/workspace/members", apiHandler.AddWorkspaceMember)
		r.With(authMw.RequireScope("workspace:write")).Patch("/workspace/members/{id}", apiHandler.UpdateWorkspaceMemberRole)
		r.With(authMw.RequireScope("workspace:write")).Delete("/workspace/members/{id}", apiHandler.RemoveWorkspaceMember)

		r.With(authMw.RequireScope("domain:read")).Get("/domains", apiHandler.ListDomains)
		r.With(authMw.RequireScope("domain:write")).Post("/domains", apiHandler.CreateDomain)
		r.With(authMw.RequireScope("domain:write")).Delete("/domains/{id}", apiHandler.DeleteDomain)
	})

	// Download encrypted file stream
	r.Get("/f/{slug}", apiHandler.DownloadFile)

	// Paste viewer & raw export
	r.Get("/p/{slug}", apiHandler.GetPasteHandler)
	r.Get("/p/{slug}/raw", apiHandler.GetPasteHandler)

	// Redirect slug fast path (root level /{slug})
	r.Get("/{slug}", apiHandler.RedirectHandler)

	srv := &http.Server{
		Addr:         ":" + cfg.Port,
		Handler:      r,
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 10 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	serverErr := make(chan error, 1)
	go func() {
		logger.Info("Relay server starting", "addr", srv.Addr, "db_backend", sanitizeDBLogTarget(cfg.DBPath))
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			serverErr <- err
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)

	select {
	case err := <-serverErr:
		return err
	case <-stop:
		logger.Info("shutting down gracefully...")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(ctx)
	}
}

// sanitizeDBLogTarget strips credentials from database URLs before logging.
func sanitizeDBLogTarget(dsn string) string {
	lower := strings.ToLower(strings.TrimSpace(dsn))
	if strings.HasPrefix(lower, "postgres://") || strings.HasPrefix(lower, "postgresql://") {
		if u, err := url.Parse(dsn); err == nil && u.Host != "" {
			return fmt.Sprintf("postgres (%s%s)", u.Host, u.Path)
		}
		return "postgres"
	}
	return "sqlite"
}
