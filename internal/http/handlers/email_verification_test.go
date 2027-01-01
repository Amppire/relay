package handlers_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/relay/relay/internal/core/services"
	"github.com/relay/relay/internal/http/handlers"
	"github.com/relay/relay/internal/http/middleware"
	"github.com/relay/relay/internal/platform/analytics"
	"github.com/relay/relay/internal/platform/cache"
	"github.com/relay/relay/internal/platform/db"
	"github.com/relay/relay/internal/platform/security"
	"github.com/relay/relay/internal/platform/storage"
)

type captureMailer struct {
	mu       sync.Mutex
	sentURLs []string
	sentTo   []string
}

func (m *captureMailer) SendVerificationEmail(_ context.Context, toEmail, _ string, verifyURL string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sentTo = append(m.sentTo, toEmail)
	m.sentURLs = append(m.sentURLs, verifyURL)
	return nil
}

func (m *captureMailer) latestToken(t *testing.T) string {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.sentURLs) == 0 {
		t.Fatalf("no verification email sent")
	}
	u, err := url.Parse(m.sentURLs[len(m.sentURLs)-1])
	if err != nil {
		t.Fatalf("invalid verifyURL %q: %v", m.sentURLs[len(m.sentURLs)-1], err)
	}
	tok := u.Query().Get("token")
	if tok == "" {
		t.Fatalf("missing token query param in %q", m.sentURLs[len(m.sentURLs)-1])
	}
	return tok
}

func setupEmailVerifyTestRouter(t *testing.T, dbPath string, requireVerify bool) (http.Handler, *captureMailer, func()) {
	t.Helper()
	_ = os.Remove(dbPath)

	repo, err := db.NewSQLiteRepository(dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}

	memCache := cache.NewMemoryCache()
	analyticsWorker := analytics.NewAsyncBuffer(repo, 100, 10, 50*time.Millisecond, nil)
	policyService := services.NewPolicyService(repo, nil)
	policyService.SetCache(memCache)
	linkService := services.NewLinkService(repo, policyService, memCache, analyticsWorker, "http://localhost:8080")
	pasteService := services.NewPasteService(repo, "http://localhost:8080")
	secretService := services.NewSecretService(repo, "http://localhost:8080")
	authService := services.NewAuthService(repo)
	auditService := services.NewAuditService(repo)
	diskStore, _ := storage.NewLocalDiskStore("test_data/storage_verify")
	fileService := services.NewFileService(repo, diskStore, "http://localhost:8080")
	requestService := services.NewRequestService(repo, "http://localhost:8080")
	webhookDispatcher := services.NewWebhookDispatcher(repo)

	cm := &captureMailer{}
	sessionService := services.NewSessionService(repo)
	sessionService.SetMailer(cm, "http://localhost:8080")
	sessionService.SetRequireEmailVerification(requireVerify)

	authMw := middleware.NewAuthMiddleware(authService)
	sessionMw := middleware.NewSessionMiddleware(sessionService)
	apiHandler := handlers.NewAPIHandler(
		linkService, pasteService, secretService, policyService,
		fileService, requestService, webhookDispatcher,
		authService, auditService, sessionService,
	)

	r := chi.NewRouter()
	r.Use(security.CORSMiddleware)
	r.Use(security.SecurityHeadersMiddleware)
	r.Use(sessionMw.LoadSession)

	r.Route("/api/v1", func(r chi.Router) {
		r.Use(authMw.OptionalAuth)
		r.Use(sessionMw.CSRFProtection)

		r.Post("/auth/register", apiHandler.Register)
		r.Post("/auth/login", apiHandler.Login)
		r.Get("/auth/me", apiHandler.Me)
		r.Get("/auth/verify-email", apiHandler.VerifyEmail)
		r.Post("/auth/verify-email", apiHandler.VerifyEmail)
		r.Post("/auth/resend-verification", apiHandler.ResendVerification)
	})

	cleanup := func() {
		analyticsWorker.Close()
		repo.Close()
		_ = os.Remove(dbPath)
		_ = os.RemoveAll("test_data/storage_verify")
	}
	return r, cm, cleanup
}

func TestEmailVerificationEnforcementAndLifecycle(t *testing.T) {
	router, mailer, cleanup := setupEmailVerifyTestRouter(t, "test_email_verify.db", true)
	defer cleanup()

	// 1. Register user -> 201, no session cookie, verification email sent
	regBody, _ := json.Marshal(services.RegisterRequest{
		Email:    "verify.me@example.com",
		Password: "strongpassword123",
		Name:     "Verify User",
	})
	regReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/register", bytes.NewReader(regBody))
	regReq.Header.Set("Content-Type", "application/json")
	regRec := httptest.NewRecorder()
	router.ServeHTTP(regRec, regReq)

	if regRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d: %s", regRec.Code, regRec.Body.String())
	}
	if regRec.Header().Get("Set-Cookie") != "" {
		t.Fatalf("expected no session cookie before email verification, got %q", regRec.Header().Get("Set-Cookie"))
	}
	var regResp map[string]any
	_ = json.Unmarshal(regRec.Body.Bytes(), &regResp)
	if reqFlag, _ := regResp["email_verification_required"].(bool); !reqFlag {
		t.Fatalf("expected email_verification_required=true")
	}

	firstToken := mailer.latestToken(t)

	// 2. Login before verification must fail with 403 Forbidden
	loginBody, _ := json.Marshal(services.LoginRequest{
		Email:    "verify.me@example.com",
		Password: "strongpassword123",
	})
	loginReq1 := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(loginBody))
	loginReq1.Header.Set("Content-Type", "application/json")
	loginRec1 := httptest.NewRecorder()
	router.ServeHTTP(loginRec1, loginReq1)
	if loginRec1.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for unverified login, got %d: %s", loginRec1.Code, loginRec1.Body.String())
	}

	// 3. Resend verification -> invalidates firstToken and issues secondToken
	resendBody, _ := json.Marshal(map[string]string{"email": "verify.me@example.com"})
	resendReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/resend-verification", bytes.NewReader(resendBody))
	resendReq.Header.Set("Content-Type", "application/json")
	resendRec := httptest.NewRecorder()
	router.ServeHTTP(resendRec, resendReq)
	if resendRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for resend, got %d", resendRec.Code)
	}
	secondToken := mailer.latestToken(t)
	if secondToken == firstToken {
		t.Fatalf("expected resend to issue a new token")
	}

	// Resend for unknown email must still return 200 OK (no account enumeration)
	unknownBody, _ := json.Marshal(map[string]string{"email": "nobody@example.com"})
	unknownReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/resend-verification", bytes.NewReader(unknownBody))
	unknownReq.Header.Set("Content-Type", "application/json")
	unknownRec := httptest.NewRecorder()
	router.ServeHTTP(unknownRec, unknownReq)
	if unknownRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for unknown email resend, got %d", unknownRec.Code)
	}

	// Old token must now be rejected
	oldVerifyBody, _ := json.Marshal(map[string]string{"token": firstToken})
	oldVerifyReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/verify-email", bytes.NewReader(oldVerifyBody))
	oldVerifyReq.Header.Set("Content-Type", "application/json")
	oldVerifyRec := httptest.NewRecorder()
	router.ServeHTTP(oldVerifyRec, oldVerifyReq)
	if oldVerifyRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request for superseded token, got %d", oldVerifyRec.Code)
	}

	// 4. Verify with latest token -> 200 OK and user.email_verified == true
	verifyBody, _ := json.Marshal(map[string]string{"token": secondToken})
	verifyReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/verify-email", bytes.NewReader(verifyBody))
	verifyReq.Header.Set("Content-Type", "application/json")
	verifyRec := httptest.NewRecorder()
	router.ServeHTTP(verifyRec, verifyReq)
	if verifyRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for verify-email, got %d: %s", verifyRec.Code, verifyRec.Body.String())
	}

	// 5. Replaying the same token must fail with 400 (single-use)
	replayReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/verify-email", bytes.NewReader(verifyBody))
	replayReq.Header.Set("Content-Type", "application/json")
	replayRec := httptest.NewRecorder()
	router.ServeHTTP(replayRec, replayReq)
	if replayRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request on verification token replay, got %d", replayRec.Code)
	}

	// 6. Login now succeeds and /auth/me reports email_verified=true
	loginReq2 := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(loginBody))
	loginReq2.Header.Set("Content-Type", "application/json")
	loginRec2 := httptest.NewRecorder()
	router.ServeHTTP(loginRec2, loginReq2)
	if loginRec2.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for verified login, got %d: %s", loginRec2.Code, loginRec2.Body.String())
	}

	var sessCookie *http.Cookie
	for _, c := range loginRec2.Result().Cookies() {
		if c.Name == middleware.SessionCookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil {
		t.Fatalf("expected session cookie after verified login")
	}

	meReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	meReq.AddCookie(sessCookie)
	meRec := httptest.NewRecorder()
	router.ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for /auth/me, got %d", meRec.Code)
	}
	var meResp struct {
		User struct {
			EmailVerified bool `json:"email_verified"`
		} `json:"user"`
	}
	_ = json.Unmarshal(meRec.Body.Bytes(), &meResp)
	if !meResp.User.EmailVerified {
		t.Fatalf("expected /auth/me user.email_verified to be true")
	}
}

func TestEmailVerificationGETRedirect(t *testing.T) {
	t.Setenv("RELAY_EMAIL_VERIFY_REDIRECT_URL", "https://app.example.com/verified")
	router, mailer, cleanup := setupEmailVerifyTestRouter(t, "test_email_verify_get.db", false)
	defer cleanup()

	regBody, _ := json.Marshal(services.RegisterRequest{
		Email:    "click.link@example.com",
		Password: "strongpassword123",
		Name:     "Click Link",
	})
	regReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/register", bytes.NewReader(regBody))
	regReq.Header.Set("Content-Type", "application/json")
	regRec := httptest.NewRecorder()
	router.ServeHTTP(regRec, regReq)
	if regRec.Code != http.StatusCreated {
		t.Fatalf("register failed: %d", regRec.Code)
	}

	tok := mailer.latestToken(t)
	getReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/verify-email?token="+url.QueryEscape(tok), nil)
	getRec := httptest.NewRecorder()
	router.ServeHTTP(getRec, getReq)

	if getRec.Code != http.StatusFound || getRec.Header().Get("Location") != "https://app.example.com/verified" {
		t.Fatalf("expected 302 redirect to https://app.example.com/verified, got %d -> %q", getRec.Code, getRec.Header().Get("Location"))
	}
}
