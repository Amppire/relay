package handlers_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/relay/relay/internal/core/domain"
	"github.com/relay/relay/internal/core/services"
	"github.com/relay/relay/internal/http/handlers"
	"github.com/relay/relay/internal/http/middleware"
	"github.com/relay/relay/internal/platform/analytics"
	"github.com/relay/relay/internal/platform/cache"
	"github.com/relay/relay/internal/platform/db"
	"github.com/relay/relay/internal/platform/security"
	"github.com/relay/relay/internal/platform/storage"
)

func setupDashboardTestRouter(t *testing.T, dbPath string, oidcSvc *services.OIDCService) (http.Handler, func()) {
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
	diskStore, _ := storage.NewLocalDiskStore("test_data/storage_dash")
	fileService := services.NewFileService(repo, diskStore, "http://localhost:8080")
	requestService := services.NewRequestService(repo, "http://localhost:8080")
	webhookDispatcher := services.NewWebhookDispatcher(repo)
	sessionService := services.NewSessionService(repo)

	authMw := middleware.NewAuthMiddleware(authService)
	sessionMw := middleware.NewSessionMiddleware(sessionService)
	apiHandler := handlers.NewAPIHandler(
		linkService, pasteService, secretService, policyService,
		fileService, requestService, webhookDispatcher,
		authService, auditService, sessionService,
	)
	if oidcSvc != nil {
		apiHandler.SetOIDCService(oidcSvc)
	}

	r := chi.NewRouter()
	r.Use(security.CORSMiddleware)
	r.Use(security.SecurityHeadersMiddleware)
	r.Use(sessionMw.LoadSession)

	r.Route("/api/v1", func(r chi.Router) {
		r.Use(authMw.OptionalAuth)
		r.Use(sessionMw.CSRFProtection)

		r.Post("/auth/register", apiHandler.Register)
		r.Post("/auth/login", apiHandler.Login)
		r.Post("/auth/logout", apiHandler.Logout)
		r.Get("/auth/me", apiHandler.Me)

		r.Get("/auth/oidc/providers", apiHandler.ListOIDCProviders)
		r.Get("/auth/oidc/{provider}/login", apiHandler.OIDCLogin)
		r.Get("/auth/oidc/{provider}/callback", apiHandler.OIDCCallback)

		r.With(authMw.RequireScope("link:read")).Get("/links", apiHandler.ListLinks)
		r.Post("/links", apiHandler.CreateLink)
		r.With(authMw.RequireScope("link:read")).Get("/links/{id}", apiHandler.GetLink)
		r.With(authMw.RequireScope("link:write")).Patch("/links/{id}", apiHandler.UpdateLink)
		r.With(authMw.RequireScope("link:read")).Get("/links/{id}/stats", apiHandler.GetLinkStats)
		r.With(authMw.RequireScope("link:write")).Delete("/links/{id}", apiHandler.DeleteLink)

		r.With(authMw.RequireScope("policy:write")).Post("/policies", apiHandler.CreatePolicy)
		r.With(authMw.RequireScope("policy:read")).Get("/policies", apiHandler.ListPolicies)
		r.With(authMw.RequireScope("policy:write")).Delete("/policies/{id}", apiHandler.DeletePolicy)

		r.With(authMw.RequireScope("webhook:write")).Post("/webhooks", apiHandler.CreateWebhook)
		r.With(authMw.RequireScope("webhook:read")).Get("/webhooks", apiHandler.ListWebhooks)
		r.With(authMw.RequireScope("webhook:write")).Delete("/webhooks/{id}", apiHandler.DeleteWebhook)

		r.With(authMw.RequireScope("api_key:read")).Get("/api-keys", apiHandler.ListAPIKeys)
		r.With(authMw.RequireScope("api_key:write")).Post("/api-keys", apiHandler.CreateAPIKey)
		r.With(authMw.RequireScope("api_key:write")).Delete("/api-keys/{id}", apiHandler.RevokeAPIKey)
	})
	r.Get("/{slug}", apiHandler.RedirectHandler)

	cleanup := func() {
		analyticsWorker.Close()
		_ = repo.Close()
		_ = os.Remove(dbPath)
		_ = os.RemoveAll("test_data/storage_dash")
	}
	return r, cleanup
}

func TestDashboardCRUDAndLinkStats(t *testing.T) {
	router, cleanup := setupDashboardTestRouter(t, "test_dashboard_crud.db", nil)
	defer cleanup()

	// 1. Register owner account
	regBody, _ := json.Marshal(services.RegisterRequest{
		Email:    "owner@relay.dev",
		Password: "strongpassword123",
		Name:     "Owner",
	})
	regReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/register", bytes.NewReader(regBody))
	regReq.Header.Set("Content-Type", "application/json")
	regRec := httptest.NewRecorder()
	router.ServeHTTP(regRec, regReq)
	if regRec.Code != http.StatusCreated {
		t.Fatalf("register failed: %d %s", regRec.Code, regRec.Body.String())
	}

	var regResp struct {
		CSRFToken string `json:"csrf_token"`
	}
	_ = json.Unmarshal(regRec.Body.Bytes(), &regResp)
	var sessCookie *http.Cookie
	for _, c := range regRec.Result().Cookies() {
		if c.Name == middleware.SessionCookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil {
		t.Fatalf("expected session cookie")
	}

	doAuthReq := func(method, target string, payload any) *httptest.ResponseRecorder {
		var body *bytes.Reader
		if payload != nil {
			b, _ := json.Marshal(payload)
			body = bytes.NewReader(b)
		} else {
			body = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, target, body)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", regResp.CSRFToken)
		req.AddCookie(sessCookie)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	// 2. Create link -> GET /links/{id} -> PATCH /links/{id} -> Redirect -> GET /links/{id}/stats
	createRec := doAuthReq(http.MethodPost, "/api/v1/links", services.CreateLinkRequest{
		DestinationURL: "https://example.com/v1",
		Slug:           "dash-crud",
	})
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create link failed: %d %s", createRec.Code, createRec.Body.String())
	}
	var created services.CreateLinkResponse
	_ = json.Unmarshal(createRec.Body.Bytes(), &created)

	getRec := doAuthReq(http.MethodGet, fmt.Sprintf("/api/v1/links/%s", created.LinkID), nil)
	if getRec.Code != http.StatusOK {
		t.Fatalf("get link failed: %d %s", getRec.Code, getRec.Body.String())
	}

	newDest := "https://example.com/v2"
	patchRec := doAuthReq(http.MethodPatch, fmt.Sprintf("/api/v1/links/%s", created.LinkID), services.UpdateLinkRequest{
		DestinationURL: &newDest,
	})
	if patchRec.Code != http.StatusOK {
		t.Fatalf("patch link failed: %d %s", patchRec.Code, patchRec.Body.String())
	}
	var updated domain.LinkItem
	_ = json.Unmarshal(patchRec.Body.Bytes(), &updated)
	if updated.DestinationURL != newDest {
		t.Fatalf("expected destination %s, got %s", newDest, updated.DestinationURL)
	}

	// Trigger a redirect and poll with a bounded deadline until async analytics event is flushed
	redirReq := httptest.NewRequest(http.MethodGet, "/dash-crud", nil)
	redirReq.Header.Set("Referer", "https://news.ycombinator.com/")
	redirRec := httptest.NewRecorder()
	router.ServeHTTP(redirRec, redirReq)
	if redirRec.Code != http.StatusFound || redirRec.Header().Get("Location") != newDest {
		t.Fatalf("expected 302 to %s, got %d -> %s", newDest, redirRec.Code, redirRec.Header().Get("Location"))
	}

	var stats domain.LinkStats
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		statsRec := doAuthReq(http.MethodGet, fmt.Sprintf("/api/v1/links/%s/stats", created.LinkID), nil)
		if statsRec.Code != http.StatusOK {
			t.Fatalf("stats failed: %d %s", statsRec.Code, statsRec.Body.String())
		}
		_ = json.Unmarshal(statsRec.Body.Bytes(), &stats)
		if len(stats.RecentEvents) > 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if stats.TotalClicks < 1 {
		t.Fatalf("expected at least 1 click in stats, got %d", stats.TotalClicks)
	}
	if len(stats.RecentEvents) == 0 {
		t.Fatalf("expected async analytics event to be recorded in RecentEvents")
	}
	if stats.RecentEvents[0].LinkID != created.LinkID || stats.RecentEvents[0].Referer != "https://news.ycombinator.com/" {
		t.Fatalf("unexpected recent event: %+v", stats.RecentEvents[0])
	}
	foundReferer := false
	for _, ref := range stats.TopReferers {
		if ref.Key == "https://news.ycombinator.com/" && ref.Count >= 1 {
			foundReferer = true
			break
		}
	}
	if !foundReferer {
		t.Fatalf("expected referer bucket https://news.ycombinator.com/ in TopReferers, got %+v", stats.TopReferers)
	}

	// 3. API Keys: Create -> List -> Revoke
	keyCreateRec := doAuthReq(http.MethodPost, "/api/v1/api-keys", services.CreateAPIKeyRequest{
		Name:   "CI Key",
		Scopes: []string{"link:read"},
	})
	if keyCreateRec.Code != http.StatusCreated {
		t.Fatalf("create api key failed: %d %s", keyCreateRec.Code, keyCreateRec.Body.String())
	}
	var keyResp services.CreateAPIKeyResponse
	_ = json.Unmarshal(keyCreateRec.Body.Bytes(), &keyResp)

	keyListRec := doAuthReq(http.MethodGet, "/api/v1/api-keys", nil)
	if keyListRec.Code != http.StatusOK || !strings.Contains(keyListRec.Body.String(), "CI Key") {
		t.Fatalf("list api keys failed: %d %s", keyListRec.Code, keyListRec.Body.String())
	}

	keyDelRec := doAuthReq(http.MethodDelete, fmt.Sprintf("/api/v1/api-keys/%s", keyResp.ID), nil)
	if keyDelRec.Code != http.StatusNoContent {
		t.Fatalf("revoke api key failed: %d %s", keyDelRec.Code, keyDelRec.Body.String())
	}

	// 4. Policies: Create -> Delete
	polCreateRec := doAuthReq(http.MethodPost, "/api/v1/policies", services.CreatePolicyRequest{
		Name: "Corp Only",
		Rules: domain.PolicyRule{
			Allow: domain.RuleDefinition{
				AllowedCIDRs: []string{"10.0.0.0/8"},
			},
		},
	})
	if polCreateRec.Code != http.StatusCreated {
		t.Fatalf("create policy failed: %d %s", polCreateRec.Code, polCreateRec.Body.String())
	}
	var pol domain.Policy
	_ = json.Unmarshal(polCreateRec.Body.Bytes(), &pol)

	polDelRec := doAuthReq(http.MethodDelete, fmt.Sprintf("/api/v1/policies/%s", pol.ID), nil)
	if polDelRec.Code != http.StatusNoContent {
		t.Fatalf("delete policy failed: %d %s", polDelRec.Code, polDelRec.Body.String())
	}

	// 5. Webhooks: Create -> List -> Delete
	whCreateRec := doAuthReq(http.MethodPost, "/api/v1/webhooks", services.CreateWebhookRequest{
		URL:    "https://example.com/hook",
		Events: []string{"link.created"},
	})
	if whCreateRec.Code != http.StatusCreated {
		t.Fatalf("create webhook failed: %d %s", whCreateRec.Code, whCreateRec.Body.String())
	}
	var wh domain.Webhook
	_ = json.Unmarshal(whCreateRec.Body.Bytes(), &wh)

	whListRec := doAuthReq(http.MethodGet, "/api/v1/webhooks", nil)
	if whListRec.Code != http.StatusOK || !strings.Contains(whListRec.Body.String(), "https://example.com/hook") {
		t.Fatalf("list webhooks failed: %d %s", whListRec.Code, whListRec.Body.String())
	}

	whDelRec := doAuthReq(http.MethodDelete, fmt.Sprintf("/api/v1/webhooks/%s", wh.ID), nil)
	if whDelRec.Code != http.StatusNoContent {
		t.Fatalf("delete webhook failed: %d %s", whDelRec.Code, whDelRec.Body.String())
	}
}

func TestOIDCLoginAndCallbackPKCEFlow(t *testing.T) {
	var capturedChallenge string
	var idpURL string
	var nextSub = "oidc-sub-123"
	var nextEmail = "sso.user@company.com"

	// Mock TLS OIDC Identity Provider requiring client_secret_basic (OIDC Discovery default)
	idp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"authorization_endpoint":              idpURL + "/authorize",
				"token_endpoint":                      idpURL + "/token",
				"userinfo_endpoint":                   idpURL + "/userinfo",
				"token_endpoint_auth_methods_supported": []string{"client_secret_basic"},
			})
		case "/token":
			cid, csec, ok := r.BasicAuth()
			if !ok || cid != "relay-client" || csec != "relay-secret" {
				t.Errorf("expected client_secret_basic auth, got ok=%v cid=%q", ok, cid)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if err := r.ParseForm(); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			verifier := r.FormValue("code_verifier")
			sum := sha256.Sum256([]byte(verifier))
			gotChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
			if gotChallenge != capturedChallenge {
				t.Errorf("PKCE challenge mismatch: got %s, want %s", gotChallenge, capturedChallenge)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{
				"access_token": "mock_access_token_xyz",
				"token_type":   "Bearer",
			})
		case "/userinfo":
			if r.Header.Get("Authorization") != "Bearer mock_access_token_xyz" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			verified := true
			_ = json.NewEncoder(w).Encode(services.OIDCUserInfo{
				Sub:           nextSub,
				Email:         nextEmail,
				EmailVerified: &verified,
				Name:          "SSO User",
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer idp.Close()
	idpURL = idp.URL

	// Plaintext http:// issuer must be rejected
	insecureSvc := services.NewOIDCService([]services.OIDCProviderConfig{
		{Name: "insecure", Issuer: "http://idp.example.com", ClientID: "c", ClientSecret: "s"},
	}, "")
	if len(insecureSvc.ListProviders()) != 0 {
		t.Fatalf("expected plaintext http:// OIDC issuer to be rejected, got %v", insecureSvc.ListProviders())
	}

	oidcSvc := services.NewOIDCService([]services.OIDCProviderConfig{
		{
			Name:         "okta",
			Issuer:       idp.URL,
			ClientID:     "relay-client",
			ClientSecret: "relay-secret",
		},
	}, "")
	oidcSvc.SetHTTPClient(idp.Client())

	router, cleanup := setupDashboardTestRouter(t, "test_oidc.db", oidcSvc)
	defer cleanup()

	// 1. List providers
	provRec := httptest.NewRecorder()
	router.ServeHTTP(provRec, httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/providers", nil))
	if provRec.Code != http.StatusOK || !strings.Contains(provRec.Body.String(), "okta") {
		t.Fatalf("expected okta in providers, got %d: %s", provRec.Code, provRec.Body.String())
	}

	// 2. Begin login -> 302 redirect with PKCE + state cookie
	loginRec := httptest.NewRecorder()
	router.ServeHTTP(loginRec, httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/okta/login", nil))
	if loginRec.Code != http.StatusFound {
		t.Fatalf("expected 302 redirect, got %d: %s", loginRec.Code, loginRec.Body.String())
	}

	loc, err := url.Parse(loginRec.Header().Get("Location"))
	if err != nil {
		t.Fatalf("invalid redirect location: %v", err)
	}
	state := loc.Query().Get("state")
	capturedChallenge = loc.Query().Get("code_challenge")
	if state == "" || capturedChallenge == "" {
		t.Fatalf("expected state and code_challenge in redirect URL")
	}

	var stateCookie *http.Cookie
	for _, c := range loginRec.Result().Cookies() {
		if c.Name == "relay_oidc_state" {
			stateCookie = c
		}
	}
	if stateCookie == nil {
		t.Fatalf("expected relay_oidc_state cookie")
	}

	// 3. Callback without state cookie must fail (login CSRF protection)
	badCbRec := httptest.NewRecorder()
	router.ServeHTTP(badCbRec, httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/okta/callback?code=authcode&state="+state, nil))
	if badCbRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when state cookie is missing, got %d", badCbRec.Code)
	}

	// 4. Valid callback -> auto-provisions user and sets relay_session cookie
	cbReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/okta/callback?code=authcode&state="+state, nil)
	cbReq.AddCookie(stateCookie)
	cbRec := httptest.NewRecorder()
	router.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK from OIDC callback, got %d: %s", cbRec.Code, cbRec.Body.String())
	}

	var sessCookie *http.Cookie
	for _, c := range cbRec.Result().Cookies() {
		if c.Name == middleware.SessionCookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil {
		t.Fatalf("expected relay_session cookie from OIDC callback")
	}

	// 5. Verify session works on /api/v1/auth/me
	meReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	meReq.AddCookie(sessCookie)
	meRec := httptest.NewRecorder()
	router.ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusOK || !strings.Contains(meRec.Body.String(), "sso.user@company.com") {
		t.Fatalf("expected /me to return OIDC user, got %d: %s", meRec.Code, meRec.Body.String())
	}

	// 6. Replaying the same OIDC state must be rejected
	replayReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/okta/callback?code=authcode&state="+state, nil)
	replayReq.AddCookie(stateCookie)
	replayRec := httptest.NewRecorder()
	router.ServeHTTP(replayRec, replayReq)
	if replayRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on OIDC state replay, got %d", replayRec.Code)
	}

	// 7. Unlinked local email pre-hijacking protection: pre-register victim@company.com locally,
	// then OIDC login with same email must return 409 Conflict instead of binding to the local account.
	registerTestUser(t, router, "victim@company.com", "attacker-pass-123", "Attacker PreReg")
	nextSub = "oidc-sub-victim"
	nextEmail = "victim@company.com"

	loginRec2 := httptest.NewRecorder()
	router.ServeHTTP(loginRec2, httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/okta/login", nil))
	loc2, _ := url.Parse(loginRec2.Header().Get("Location"))
	state2 := loc2.Query().Get("state")
	capturedChallenge = loc2.Query().Get("code_challenge")
	var stateCookie2 *http.Cookie
	for _, c := range loginRec2.Result().Cookies() {
		if c.Name == "relay_oidc_state" {
			stateCookie2 = c
		}
	}

	cbReq2 := httptest.NewRequest(http.MethodGet, "/api/v1/auth/oidc/okta/callback?code=authcode&state="+state2, nil)
	cbReq2.AddCookie(stateCookie2)
	cbRec2 := httptest.NewRecorder()
	router.ServeHTTP(cbRec2, cbReq2)
	if cbRec2.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on unlinked local email collision, got %d: %s", cbRec2.Code, cbRec2.Body.String())
	}
}

func TestCachedRedirectMaxAccessesAndPolicyDeletionInvalidation(t *testing.T) {
	router, cleanup := setupDashboardTestRouter(t, "test_cache_limits_policy.db", nil)
	defer cleanup()

	cookie, csrf := registerTestUser(t, router, "cacheops@example.com", "strongpassword123", "Cache Ops")

	doAuthReq := func(method, path string, payload any) *httptest.ResponseRecorder {
		var body *bytes.Reader
		if payload != nil {
			b, _ := json.Marshal(payload)
			body = bytes.NewReader(b)
		} else {
			body = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, body)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", csrf)
		req.AddCookie(cookie)
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec
	}

	// 1. Link created with max_accesses=2 must stop redirecting on 3rd cached request
	maxTwo := int64(2)
	cRec := doAuthReq(http.MethodPost, "/api/v1/links", services.CreateLinkRequest{
		DestinationURL: "https://example.com/limited",
		Slug:           "limited-create",
		MaxAccesses:    &maxTwo,
	})
	if cRec.Code != http.StatusCreated {
		t.Fatalf("create limited link failed: %d", cRec.Code)
	}
	for i := 1; i <= 3; i++ {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/limited-create", nil))
		if i <= 2 && rec.Code != http.StatusFound {
			t.Fatalf("expected 302 on hit %d, got %d", i, rec.Code)
		}
		if i == 3 && rec.Code != http.StatusNotFound {
			t.Fatalf("expected 404 after max_accesses reached on cached link, got %d", rec.Code)
		}
	}

	// 2. Link patched with max_accesses=1 must stop redirecting on 2nd cached request
	cRec2 := doAuthReq(http.MethodPost, "/api/v1/links", services.CreateLinkRequest{
		DestinationURL: "https://example.com/patch-limited",
		Slug:           "limited-patch",
	})
	var created2 services.CreateLinkResponse
	_ = json.Unmarshal(cRec2.Body.Bytes(), &created2)

	maxOne := int64(1)
	pRec := doAuthReq(http.MethodPatch, fmt.Sprintf("/api/v1/links/%s", created2.LinkID), services.UpdateLinkRequest{
		MaxAccesses: &maxOne,
	})
	if pRec.Code != http.StatusOK {
		t.Fatalf("patch max_accesses failed: %d", pRec.Code)
	}
	rec1 := httptest.NewRecorder()
	router.ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, "/limited-patch", nil))
	if rec1.Code != http.StatusFound {
		t.Fatalf("expected 302 on first patched redirect, got %d", rec1.Code)
	}
	rec2 := httptest.NewRecorder()
	router.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/limited-patch", nil))
	if rec2.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on second patched redirect past max_accesses, got %d", rec2.Code)
	}

	// 3. Policy deletion must invalidate cached redirects so previously bound links continue working
	polRec := doAuthReq(http.MethodPost, "/api/v1/policies", services.CreatePolicyRequest{
		Name: "Allow Local",
		Rules: domain.PolicyRule{
			Allow: domain.RuleDefinition{AllowedCIDRs: []string{"10.0.0.0/8"}},
		},
	})
	var pol domain.Policy
	_ = json.Unmarshal(polRec.Body.Bytes(), &pol)

	polLinkRec := doAuthReq(http.MethodPost, "/api/v1/links", services.CreateLinkRequest{
		DestinationURL: "https://example.com/pol-bound",
		Slug:           "pol-bound",
		PolicyID:       &pol.ID,
	})
	if polLinkRec.Code != http.StatusCreated {
		t.Fatalf("create policy-bound link failed: %d", polLinkRec.Code)
	}

	// Warm cache via allowed IP
	okReq := httptest.NewRequest(http.MethodGet, "/pol-bound", nil)
	okReq.RemoteAddr = "10.1.2.3:1234"
	okRec := httptest.NewRecorder()
	router.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusFound {
		t.Fatalf("expected 302 before policy deletion, got %d", okRec.Code)
	}

	// Delete policy -> cache must be invalidated so redirect succeeds without policy
	delPolRec := doAuthReq(http.MethodDelete, fmt.Sprintf("/api/v1/policies/%s", pol.ID), nil)
	if delPolRec.Code != http.StatusNoContent {
		t.Fatalf("delete policy failed: %d", delPolRec.Code)
	}

	afterDelReq := httptest.NewRequest(http.MethodGet, "/pol-bound", nil)
	afterDelReq.RemoteAddr = "203.0.113.55:1234"
	afterDelRec := httptest.NewRecorder()
	router.ServeHTTP(afterDelRec, afterDelReq)
	if afterDelRec.Code != http.StatusFound {
		t.Fatalf("expected 302 after policy deletion (cache invalidated), got %d", afterDelRec.Code)
	}
}
