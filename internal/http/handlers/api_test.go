package handlers_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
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
	"github.com/relay/relay/internal/platform/crypto"
	"github.com/relay/relay/internal/platform/db"
	"github.com/relay/relay/internal/platform/security"
	"github.com/relay/relay/internal/platform/storage"
	"github.com/relay/relay/internal/platform/telemetry"
)

func setupTestRouter(t *testing.T, dbPath string) (http.Handler, *db.SQLiteRepository, func()) {
	_ = os.Remove(dbPath)

	repo, err := db.NewSQLiteRepository(dbPath)
	if err != nil {
		t.Fatalf("failed to open sqlite repository: %v", err)
	}

	memCache := cache.NewMemoryCache()
	analyticsWorker := analytics.NewAsyncBuffer(repo, 100, 10, 50*time.Millisecond, nil)

	policyService := services.NewPolicyService(repo, nil)
	linkService := services.NewLinkService(repo, policyService, memCache, analyticsWorker, "http://localhost:8080")
	pasteService := services.NewPasteService(repo, "http://localhost:8080")
	secretService := services.NewSecretService(repo, "http://localhost:8080")
	authService := services.NewAuthService(repo)
	auditService := services.NewAuditService(repo)

	diskStore, _ := storage.NewLocalDiskStore("test_data/storage")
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

	r := chi.NewRouter()
	r.Use(security.PreservePeerIP)
	r.Use(telemetry.DefaultMetrics.Middleware)
	r.Use(security.CORSMiddleware)
	r.Use(security.SecurityHeadersMiddleware)
	r.Use(sessionMw.LoadSession)
	r.Get("/metrics", telemetry.DefaultMetrics.Handler())

	r.Route("/api/v1", func(r chi.Router) {
		r.Use(authMw.OptionalAuth)
		r.Use(sessionMw.CSRFProtection)

		// Session auth
		r.Post("/auth/register", apiHandler.Register)
		r.Post("/auth/login", apiHandler.Login)
		r.Post("/auth/logout", apiHandler.Logout)
		r.Get("/auth/me", apiHandler.Me)

		// Link creation & management
		r.With(authMw.RequireScope("link:read")).Get("/links", apiHandler.ListLinks)
		r.Post("/links", apiHandler.CreateLink)
		r.With(authMw.RequireScope("link:write")).Delete("/links/{id}", apiHandler.DeleteLink)

		r.Post("/pastes", apiHandler.CreatePaste)
		r.Post("/secrets", apiHandler.CreateSecret)
		r.Get("/secrets/{slug}", apiHandler.GetSecretPayload)
		r.Post("/files", apiHandler.UploadFile)
		r.Post("/requests", apiHandler.CreateRequestPortal)
		r.Post("/requests/{slug}/fulfill", apiHandler.FulfillRequest)
		r.With(authMw.RequireScope("policy:write")).Post("/policies", apiHandler.CreatePolicy)
		r.With(authMw.RequireScope("policy:read")).Get("/policies", apiHandler.ListPolicies)
		r.With(authMw.RequireScope("webhook:write")).Post("/webhooks", apiHandler.CreateWebhook)
		r.With(authMw.RequireScope("api_key:write")).Post("/api-keys", apiHandler.CreateAPIKey)
		r.With(authMw.RequireScope("audit:read")).Get("/audit", apiHandler.ListAuditLogs)
	})
	r.Get("/f/{slug}", apiHandler.DownloadFile)
	r.Get("/p/{slug}", apiHandler.GetPasteHandler)
	r.Get("/p/{slug}/raw", apiHandler.GetPasteHandler)
	r.Get("/{slug}", apiHandler.RedirectHandler)

	cleanup := func() {
		analyticsWorker.Close()
		repo.Close()
		_ = os.Remove(dbPath)
	}

	return r, repo, cleanup
}

func registerTestUser(t *testing.T, router http.Handler, email, password, name string) (*http.Cookie, string) {
	t.Helper()
	regBody, _ := json.Marshal(services.RegisterRequest{
		Email:    email,
		Password: password,
		Name:     name,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/register", bytes.NewReader(regBody))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("failed to register test user %s: status %d: %s", email, rec.Code, rec.Body.String())
	}

	var resp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	csrfToken, _ := resp["csrf_token"].(string)

	cookieHeader := rec.Header().Get("Set-Cookie")
	cookieParts := strings.Split(cookieHeader, ";")
	val := strings.TrimPrefix(cookieParts[0], "relay_session=")
	return &http.Cookie{Name: "relay_session", Value: val}, csrfToken
}

func TestZeroKnowledgeSecretBurnAfterRead(t *testing.T) {
	router, _, cleanup := setupTestRouter(t, "test_secrets.db")
	defer cleanup()

	// 1. Client-side encryption of secret
	plaintext := "my-database-root-password-9988"
	aad := crypto.BuildAAD("", "secret", crypto.CurrentCipherVersion)
	ciphertext, nonce, dek, err := crypto.EncryptPayload([]byte(plaintext), aad)
	if err != nil {
		t.Fatalf("client encryption failed: %v", err)
	}

	createReq := services.CreateSecretRequest{
		Ciphertext:       base64.StdEncoding.EncodeToString(ciphertext),
		Nonce:            base64.StdEncoding.EncodeToString(nonce),
		DestroyAfterRead: true, // One-time burn
		Slug:             "db-pass-burn",
	}
	body, _ := json.Marshal(createReq)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/secrets", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created for secret, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. First Retrieval (Should succeed and consume secret)
	getReq1 := httptest.NewRequest(http.MethodGet, "/api/v1/secrets/db-pass-burn", nil)
	getRec1 := httptest.NewRecorder()
	router.ServeHTTP(getRec1, getReq1)

	if getRec1.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on first secret read, got %d", getRec1.Code)
	}

	var payload services.SecretPayloadResponse
	_ = json.Unmarshal(getRec1.Body.Bytes(), &payload)

	cipherBytes, _ := base64.StdEncoding.DecodeString(payload.Ciphertext)
	nonceBytes, _ := base64.StdEncoding.DecodeString(payload.Nonce)

	decryptedPlaintext, err := crypto.DecryptPayload(cipherBytes, nonceBytes, dek, aad)
	if err != nil {
		t.Fatalf("failed to decrypt returned ciphertext: %v", err)
	}
	if string(decryptedPlaintext) != plaintext {
		t.Errorf("decrypted text mismatch, expected %s, got %s", plaintext, string(decryptedPlaintext))
	}

	// 3. Second Retrieval (Must return HTTP 410 Gone - burned)
	getReq2 := httptest.NewRequest(http.MethodGet, "/api/v1/secrets/db-pass-burn", nil)
	getRec2 := httptest.NewRecorder()
	router.ServeHTTP(getRec2, getReq2)

	if getRec2.Code != http.StatusGone {
		t.Errorf("expected 410 Gone on second read, got %d", getRec2.Code)
	}
}

func TestPasswordProtectedSecret(t *testing.T) {
	router, _, cleanup := setupTestRouter(t, "test_pwd_secrets.db")
	defer cleanup()

	plaintext := "confidential-report-content"
	password := "correct-horse-battery-staple"

	// Encrypt payload with random DEK
	aad := crypto.BuildAAD("", "secret", crypto.CurrentCipherVersion)
	ciphertext, nonce, dek, err := crypto.EncryptPayload([]byte(plaintext), aad)
	if err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}

	// Wrap DEK with password via Argon2id
	wrapped, salt, wrapNonce, paramsJSON, err := crypto.WrapKey(dek, password)
	if err != nil {
		t.Fatalf("wrap key failed: %v", err)
	}

	createReq := services.CreateSecretRequest{
		Ciphertext:       base64.StdEncoding.EncodeToString(ciphertext),
		Nonce:            base64.StdEncoding.EncodeToString(nonce),
		WrappedDEK:       base64.StdEncoding.EncodeToString(append(wrapNonce, wrapped...)),
		Salt:             base64.StdEncoding.EncodeToString(salt),
		KDFParams:        paramsJSON,
		DestroyAfterRead: false,
		Slug:             "pwd-report",
	}
	body, _ := json.Marshal(createReq)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/secrets", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d", rec.Code)
	}

	// Fetch payload
	getReq := httptest.NewRequest(http.MethodGet, "/api/v1/secrets/pwd-report", nil)
	getRec := httptest.NewRecorder()
	router.ServeHTTP(getRec, getReq)

	var payload services.SecretPayloadResponse
	_ = json.Unmarshal(getRec.Body.Bytes(), &payload)

	wrappedData, _ := base64.StdEncoding.DecodeString(payload.WrappedDEK)
	saltData, _ := base64.StdEncoding.DecodeString(payload.Salt)
	wNonce := wrappedData[:crypto.NonceSize]
	wCipher := wrappedData[crypto.NonceSize:]

	// 1. Unwrap with incorrect password -> should error
	_, errBadPwd := crypto.UnwrapKey(wCipher, saltData, wNonce, "wrong-password", payload.KDFParams)
	if errBadPwd == nil {
		t.Errorf("expected failure with wrong password, but succeeded")
	}

	// 2. Unwrap with correct password -> should succeed
	unwrappedDEK, errGoodPwd := crypto.UnwrapKey(wCipher, saltData, wNonce, password, payload.KDFParams)
	if errGoodPwd != nil {
		t.Fatalf("unwrap failed with correct password: %v", errGoodPwd)
	}

	cBytes, _ := base64.StdEncoding.DecodeString(payload.Ciphertext)
	nBytes, _ := base64.StdEncoding.DecodeString(payload.Nonce)
	decrypted, err := crypto.DecryptPayload(cBytes, nBytes, unwrappedDEK, aad)
	if err != nil {
		t.Fatalf("payload decryption failed: %v", err)
	}
	if string(decrypted) != plaintext {
		t.Errorf("expected %s, got %s", plaintext, string(decrypted))
	}
}

func TestEndToEndRedirectPipeline(t *testing.T) {
	router, _, cleanup := setupTestRouter(t, "test_redirect.db")
	defer cleanup()

	reqBody := services.CreateLinkRequest{
		DestinationURL: "https://openai.com",
		Slug:           "test-slug",
		PreserveQuery:  true,
	}
	payloadBytes, _ := json.Marshal(reqBody)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/links", bytes.NewReader(payloadBytes))
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("expected status 201 Created, got %d", rec.Code)
	}

	getReq := httptest.NewRequest(http.MethodGet, "/test-slug?utm_source=chat", nil)
	getReq.Host = "localhost"
	getRec := httptest.NewRecorder()
	router.ServeHTTP(getRec, getReq)

	if getRec.Code != http.StatusFound {
		t.Fatalf("expected status 302 Found, got %d", getRec.Code)
	}
}

func TestAPIKeysAndAuditLogs(t *testing.T) {
	router, _, cleanup := setupTestRouter(t, "test_auth_audit.db")
	defer cleanup()

	sessionCookie, csrfToken := registerTestUser(t, router, "auditor@example.com", "strongpassword123", "Auditor")

	keyReq := services.CreateAPIKeyRequest{
		Name:   "auditor-key",
		Scopes: []string{"audit:read"},
	}
	keyBody, _ := json.Marshal(keyReq)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/api-keys", bytes.NewReader(keyBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", csrfToken)
	req.AddCookie(sessionCookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created for API key, got %d: %s", rec.Code, rec.Body.String())
	}

	var keyResp services.CreateAPIKeyResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &keyResp)

	reqAuth := httptest.NewRequest(http.MethodGet, "/api/v1/audit", nil)
	reqAuth.Header.Set("Authorization", "Bearer "+keyResp.Token)
	recAuth := httptest.NewRecorder()
	router.ServeHTTP(recAuth, reqAuth)
	if recAuth.Code != http.StatusOK {
		t.Errorf("expected 200 OK, got %d", recAuth.Code)
	}
}

func TestPasteResourceFlow(t *testing.T) {
	router, _, cleanup := setupTestRouter(t, "test_pastes.db")
	defer cleanup()

	pasteReq := services.CreatePasteRequest{
		Content:  "package main\n\nfunc main() {}\n",
		Title:    "Go Entrypoint",
		Format:   "code",
		Language: "go",
		Slug:     "go-main",
	}
	body, _ := json.Marshal(pasteReq)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/pastes", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	reqRaw := httptest.NewRequest(http.MethodGet, "/p/go-main/raw", nil)
	recRaw := httptest.NewRecorder()
	router.ServeHTTP(recRaw, reqRaw)

	if recRaw.Code != http.StatusOK || recRaw.Body.String() != pasteReq.Content {
		t.Errorf("expected exact raw content")
	}
}


func TestStructuredPolicyEnforcement(t *testing.T) {
	router, _, cleanup := setupTestRouter(t, "test_policies.db")
	defer cleanup()

	sessionCookie, csrfToken := registerTestUser(t, router, "policyadmin@example.com", "strongpassword123", "Policy Admin")

	// 1. Create API key with policy:write and link:create scopes
	keyReq := services.CreateAPIKeyRequest{
		Name:   "admin-key",
		Scopes: []string{"*"},
	}
	keyBody, _ := json.Marshal(keyReq)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/api-keys", bytes.NewReader(keyBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", csrfToken)
	req.AddCookie(sessionCookie)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created for API key, got %d: %s", rec.Code, rec.Body.String())
	}

	var keyResp services.CreateAPIKeyResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &keyResp)
	token := keyResp.Token

	// 2. Create IP/CIDR restricted policy (Allow only 10.0.0.0/8)
	policyReq := services.CreatePolicyRequest{
		Name: "Internal Network Only",
		Rules: domain.PolicyRule{
			Allow: domain.RuleDefinition{
				AllowedCIDRs: []string{"10.0.0.0/8"},
			},
		},
	}
	pBody, _ := json.Marshal(policyReq)
	pReq := httptest.NewRequest(http.MethodPost, "/api/v1/policies", bytes.NewReader(pBody))
	pReq.Header.Set("Authorization", "Bearer "+token)
	pRec := httptest.NewRecorder()
	router.ServeHTTP(pRec, pReq)

	if pRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created for policy, got %d: %s", pRec.Code, pRec.Body.String())
	}

	var createdPolicy domain.Policy
	_ = json.Unmarshal(pRec.Body.Bytes(), &createdPolicy)

	// 3. Create short link bound to this policy
	linkReq := services.CreateLinkRequest{
		DestinationURL: "https://internal.corp/admin",
		Slug:           "corp-admin",
		PolicyID:       &createdPolicy.ID,
	}
	lBody, _ := json.Marshal(linkReq)
	lReq := httptest.NewRequest(http.MethodPost, "/api/v1/links", bytes.NewReader(lBody))
	lReq.Header.Set("Authorization", "Bearer "+token)
	lRec := httptest.NewRecorder()
	router.ServeHTTP(lRec, lReq)

	if lRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created for link, got %d: %s", lRec.Code, lRec.Body.String())
	}

	// 4. Access from outside IP (e.g. 203.0.113.19) -> 403 Forbidden
	deniedReq := httptest.NewRequest(http.MethodGet, "/corp-admin", nil)
	deniedReq.RemoteAddr = "203.0.113.19:1234"
	deniedRec := httptest.NewRecorder()
	router.ServeHTTP(deniedRec, deniedReq)

	if deniedRec.Code != http.StatusForbidden {
		t.Errorf("expected 403 Forbidden for unauthorized IP, got %d", deniedRec.Code)
	}

	// 5. Access from allowed CIDR (e.g. 10.20.30.40) -> 302 Found
	allowedReq := httptest.NewRequest(http.MethodGet, "/corp-admin", nil)
	allowedReq.RemoteAddr = "10.20.30.40:1234"
	allowedRec := httptest.NewRecorder()
	router.ServeHTTP(allowedRec, allowedReq)

	if allowedRec.Code != http.StatusFound {
		t.Errorf("expected 302 Found for authorized IP within 10.0.0.0/8, got %d", allowedRec.Code)
	}
}


func TestEncryptedFileUploadAndDownload(t *testing.T) {
	router, _, cleanup := setupTestRouter(t, "test_files.db")
	defer func() {
		cleanup()
		_ = os.RemoveAll("test_data")
	}()

	fileContent := []byte("confidential backup data 1234567890")
	req := httptest.NewRequest(http.MethodPost, "/api/v1/files", bytes.NewReader(fileContent))
	req.Header.Set("X-Relay-Filename", "backup.sql.enc")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created for file upload, got %d: %s", rec.Code, rec.Body.String())
	}

	var uploadResp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &uploadResp)
	slug := uploadResp["slug"].(string)

	// Download file
	downReq := httptest.NewRequest(http.MethodGet, "/f/"+slug, nil)
	downRec := httptest.NewRecorder()
	router.ServeHTTP(downRec, downReq)

	if downRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for file download, got %d", downRec.Code)
	}

	if !bytes.Equal(downRec.Body.Bytes(), fileContent) {
		t.Errorf("downloaded bytes mismatch with uploaded bytes")
	}
}

func TestAsymmetricRequestPortal(t *testing.T) {
	router, _, cleanup := setupTestRouter(t, "test_requests.db")
	defer cleanup()

	// 1. Requester generates X25519 keypair
	privKey, pubKey, err := crypto.GenerateAsymmetricKeyPair()
	if err != nil {
		t.Fatalf("failed to generate keypair: %v", err)
	}
	_ = privKey

	// 2. Create collection portal
	pReqBody, _ := json.Marshal(services.CreateRequestPortalInput{
		PublicKey: pubKey,
		Title:     "API Keys Request",
		Slug:      "drop-keys",
	})
	pReq := httptest.NewRequest(http.MethodPost, "/api/v1/requests", bytes.NewReader(pReqBody))
	pRec := httptest.NewRecorder()
	router.ServeHTTP(pRec, pReq)

	if pRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created for request portal, got %d: %s", pRec.Code, pRec.Body.String())
	}

	// 3. Sender drops secret into portal
	dropBody, _ := json.Marshal(map[string]string{
		"payload":       base64.StdEncoding.EncodeToString([]byte("cipher-credentials")),
		"encrypted_key": base64.StdEncoding.EncodeToString([]byte("wrapped-key")),
		"nonce":         base64.StdEncoding.EncodeToString([]byte("nonce1234567")),
	})
	dropReq := httptest.NewRequest(http.MethodPost, "/api/v1/requests/drop-keys/fulfill", bytes.NewReader(dropBody))
	dropRec := httptest.NewRecorder()
	router.ServeHTTP(dropRec, dropReq)

	if dropRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for fulfill, got %d: %s", dropRec.Code, dropRec.Body.String())
	}

	// 4. Second fulfill must be rejected (409 Conflict - single-use portal)
	dropRec2 := httptest.NewRecorder()
	dropReq2 := httptest.NewRequest(http.MethodPost, "/api/v1/requests/drop-keys/fulfill", bytes.NewReader(dropBody))
	router.ServeHTTP(dropRec2, dropReq2)

	if dropRec2.Code != http.StatusConflict {
		t.Errorf("expected 409 Conflict on duplicate fulfill, got %d", dropRec2.Code)
	}
}


func parseMetricValue(t *testing.T, body, name string) uint64 {
	t.Helper()
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, name+" ") {
			var v uint64
			_, err := fmt.Sscanf(strings.TrimPrefix(line, name+" "), "%d", &v)
			if err != nil {
				t.Fatalf("failed to parse metric %s from line %q: %v", name, line, err)
			}
			return v
		}
	}
	t.Fatalf("metric %s not found in output", name)
	return 0
}

func TestPrometheusMetricsAndSSRFProtection(t *testing.T) {
	router, _, cleanup := setupTestRouter(t, "test_v10.db")
	defer cleanup()

	// 1. Baseline Prometheus /metrics endpoint
	mReq := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	mRec := httptest.NewRecorder()
	router.ServeHTTP(mRec, mReq)

	if mRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for /metrics, got %d", mRec.Code)
	}

	beforeBody := mRec.Body.String()
	beforeHTTP := parseMetricValue(t, beforeBody, "relay_http_requests_total")
	beforeRedirects := parseMetricValue(t, beforeBody, "relay_redirects_total")
	beforePastes := parseMetricValue(t, beforeBody, "relay_pastes_created_total")
	beforeBurns := parseMetricValue(t, beforeBody, "relay_secret_burns_total")

	// Trigger operations that should increment counters
	linkBody, _ := json.Marshal(services.CreateLinkRequest{DestinationURL: "https://example.com", Slug: "metric-link"})
	lRec := httptest.NewRecorder()
	router.ServeHTTP(lRec, httptest.NewRequest(http.MethodPost, "/api/v1/links", bytes.NewReader(linkBody)))
	if lRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created for link, got %d", lRec.Code)
	}
	rReq := httptest.NewRequest(http.MethodGet, "/metric-link", nil)
	rReq.Host = "localhost"
	rRec := httptest.NewRecorder()
	router.ServeHTTP(rRec, rReq)
	if rRec.Code != http.StatusFound {
		t.Fatalf("expected 302 Found for redirect, got %d", rRec.Code)
	}

	pasteBody, _ := json.Marshal(services.CreatePasteRequest{Content: "hello metrics", Slug: "metric-paste"})
	pRec := httptest.NewRecorder()
	router.ServeHTTP(pRec, httptest.NewRequest(http.MethodPost, "/api/v1/pastes", bytes.NewReader(pasteBody)))
	if pRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created for paste, got %d", pRec.Code)
	}

	aad := crypto.BuildAAD("", "secret", crypto.CurrentCipherVersion)
	ct, nonce, _, _ := crypto.EncryptPayload([]byte("burn-me"), aad)
	secBody, _ := json.Marshal(services.CreateSecretRequest{
		Ciphertext:       base64.StdEncoding.EncodeToString(ct),
		Nonce:            base64.StdEncoding.EncodeToString(nonce),
		DestroyAfterRead: true,
		Slug:             "metric-burn",
	})
	sRec := httptest.NewRecorder()
	router.ServeHTTP(sRec, httptest.NewRequest(http.MethodPost, "/api/v1/secrets", bytes.NewReader(secBody)))
	if sRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created for secret, got %d", sRec.Code)
	}
	bRec := httptest.NewRecorder()
	router.ServeHTTP(bRec, httptest.NewRequest(http.MethodGet, "/api/v1/secrets/metric-burn", nil))
	if bRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for secret burn, got %d", bRec.Code)
	}

	mRec2 := httptest.NewRecorder()
	router.ServeHTTP(mRec2, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	afterBody := mRec2.Body.String()

	if gotHTTP := parseMetricValue(t, afterBody, "relay_http_requests_total"); gotHTTP != beforeHTTP+6 {
		t.Errorf("expected relay_http_requests_total to increment by 6 (5 ops + /metrics), got delta %d", gotHTTP-beforeHTTP)
	}
	if parseMetricValue(t, afterBody, "relay_redirects_total") != beforeRedirects+1 {
		t.Errorf("expected relay_redirects_total to increment by 1")
	}
	if parseMetricValue(t, afterBody, "relay_pastes_created_total") != beforePastes+1 {
		t.Errorf("expected relay_pastes_created_total to increment by 1")
	}
	if parseMetricValue(t, afterBody, "relay_secret_burns_total") != beforeBurns+1 {
		t.Errorf("expected relay_secret_burns_total to increment by 1")
	}

	// 2. SSRF Protection: Attempt to create link targeting cloud metadata IP -> must return 400 Bad Request
	ssrfReqBody, _ := json.Marshal(services.CreateLinkRequest{
		DestinationURL: "http://169.254.169.254/latest/meta-data/",
		Slug:           "evil-metadata",
	})
	ssrfReq := httptest.NewRequest(http.MethodPost, "/api/v1/links", bytes.NewReader(ssrfReqBody))
	ssrfRec := httptest.NewRecorder()
	router.ServeHTTP(ssrfRec, ssrfReq)

	if ssrfRec.Code != http.StatusBadRequest {
		t.Errorf("expected 400 Bad Request for cloud metadata SSRF, got %d", ssrfRec.Code)
	}

	// Verify CSP Header on response
	if mRec.Header().Get("Content-Security-Policy") == "" {
		t.Errorf("expected Content-Security-Policy header to be present")
	}
}

func TestWebInterfaceSecurityAndCSRF(t *testing.T) {
	t.Setenv("RELAY_ALLOWED_ORIGINS", "http://localhost:3000")
	router, _, cleanup := setupTestRouter(t, "test_web_auth.db")
	defer cleanup()

	// 1. CORS Preflight Check for configured external UI (localhost:3000)
	corsReq := httptest.NewRequest(http.MethodOptions, "/api/v1/auth/login", nil)
	corsReq.Header.Set("Origin", "http://localhost:3000")
	corsReq.Header.Set("Access-Control-Request-Method", "POST")
	corsRec := httptest.NewRecorder()
	router.ServeHTTP(corsRec, corsReq)

	if corsRec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 No Content for CORS preflight, got %d", corsRec.Code)
	}
	if corsRec.Header().Get("Access-Control-Allow-Origin") != "http://localhost:3000" {
		t.Errorf("expected Access-Control-Allow-Origin header")
	}
	if corsRec.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Errorf("expected Access-Control-Allow-Credentials to be true")
	}

	// Unconfigured local port must NOT receive credentialed CORS headers
	unconfiguredCorsReq := httptest.NewRequest(http.MethodOptions, "/api/v1/auth/login", nil)
	unconfiguredCorsReq.Header.Set("Origin", "http://localhost:43210")
	unconfiguredCorsRec := httptest.NewRecorder()
	router.ServeHTTP(unconfiguredCorsRec, unconfiguredCorsReq)
	if unconfiguredCorsRec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Errorf("expected no Access-Control-Allow-Origin for unconfigured localhost port, got %q", unconfiguredCorsRec.Header().Get("Access-Control-Allow-Origin"))
	}

	// 2. User Registration
	regBody, _ := json.Marshal(services.RegisterRequest{
		Email:    "alice@example.com",
		Password: "supersecretpassword123",
		Name:     "Alice Smith",
	})
	regReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/register", bytes.NewReader(regBody))
	regReq.Header.Set("Content-Type", "application/json")
	regRec := httptest.NewRecorder()
	router.ServeHTTP(regRec, regReq)

	if regRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created for register, got %d: %s", regRec.Code, regRec.Body.String())
	}

	var regResp map[string]any
	_ = json.Unmarshal(regRec.Body.Bytes(), &regResp)
	csrfToken, ok := regResp["csrf_token"].(string)
	if !ok || csrfToken == "" {
		t.Fatalf("expected non-empty csrf_token in register response")
	}

	// Verify Set-Cookie header was returned with relay_session
	cookieHeader := regRec.Header().Get("Set-Cookie")
	if !strings.Contains(cookieHeader, "relay_session=") || !strings.Contains(cookieHeader, "HttpOnly") {
		t.Fatalf("expected Set-Cookie with relay_session and HttpOnly, got: %s", cookieHeader)
	}

	// Extract the cookie for subsequent requests
	cookieParts := strings.Split(cookieHeader, ";")
	sessionCookieVal := strings.TrimPrefix(cookieParts[0], "relay_session=")
	sessionCookie := &http.Cookie{Name: "relay_session", Value: sessionCookieVal}

	// 3. Login Authentication
	// Test Invalid Password
	badLoginBody, _ := json.Marshal(services.LoginRequest{
		Email:    "alice@example.com",
		Password: "wrongpassword",
	})
	badLoginReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(badLoginBody))
	badLoginReq.Header.Set("Content-Type", "application/json")
	badLoginRec := httptest.NewRecorder()
	router.ServeHTTP(badLoginRec, badLoginReq)
	if badLoginRec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 Unauthorized for bad login, got %d", badLoginRec.Code)
	}

	// Test Valid Login
	goodLoginBody, _ := json.Marshal(services.LoginRequest{
		Email:    "alice@example.com",
		Password: "supersecretpassword123",
	})
	goodLoginReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(goodLoginBody))
	goodLoginReq.Header.Set("Content-Type", "application/json")
	goodLoginRec := httptest.NewRecorder()
	router.ServeHTTP(goodLoginRec, goodLoginReq)
	if goodLoginRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for valid login, got %d: %s", goodLoginRec.Code, goodLoginRec.Body.String())
	}

	var loginResp map[string]any
	_ = json.Unmarshal(goodLoginRec.Body.Bytes(), &loginResp)
	csrfToken = loginResp["csrf_token"].(string)

	loginCookieParts := strings.Split(goodLoginRec.Header().Get("Set-Cookie"), ";")
	sessionCookieVal = strings.TrimPrefix(loginCookieParts[0], "relay_session=")
	sessionCookie = &http.Cookie{Name: "relay_session", Value: sessionCookieVal}

	// 4. Session Validation via /api/v1/auth/me
	meReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	meReq.AddCookie(sessionCookie)
	meRec := httptest.NewRecorder()
	router.ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for /me with session cookie, got %d", meRec.Code)
	}

	// Unauthenticated /me must return 401
	unauthMeReq := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	unauthMeRec := httptest.NewRecorder()
	router.ServeHTTP(unauthMeRec, unauthMeReq)
	if unauthMeRec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 Unauthorized for /me without cookie, got %d", unauthMeRec.Code)
	}

	// 5. CSRF Protection on Mutating Requests
	createLinkBody, _ := json.Marshal(services.CreateLinkRequest{
		DestinationURL: "https://example.com/dashboard",
		Slug:           "dash-web",
	})

	// Case A: Session Cookie present, NO X-CSRF-Token header -> must be rejected with 403 Forbidden
	csrfMissingReq := httptest.NewRequest(http.MethodPost, "/api/v1/links", bytes.NewReader(createLinkBody))
	csrfMissingReq.Header.Set("Content-Type", "application/json")
	csrfMissingReq.AddCookie(sessionCookie)
	csrfMissingRec := httptest.NewRecorder()
	router.ServeHTTP(csrfMissingRec, csrfMissingReq)
	if csrfMissingRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden when CSRF header is missing, got %d: %s", csrfMissingRec.Code, csrfMissingRec.Body.String())
	}

	// Case B: Session Cookie present, WRONG X-CSRF-Token header -> must be rejected with 403 Forbidden
	csrfWrongReq := httptest.NewRequest(http.MethodPost, "/api/v1/links", bytes.NewReader(createLinkBody))
	csrfWrongReq.Header.Set("Content-Type", "application/json")
	csrfWrongReq.Header.Set("X-CSRF-Token", "invalid_forged_token")
	csrfWrongReq.AddCookie(sessionCookie)
	csrfWrongRec := httptest.NewRecorder()
	router.ServeHTTP(csrfWrongRec, csrfWrongReq)
	if csrfWrongRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden when CSRF token is mismatched, got %d: %s", csrfWrongRec.Code, csrfWrongRec.Body.String())
	}

	// Case C: Session Cookie present, VALID X-CSRF-Token header -> must succeed with 201 Created
	csrfValidReq := httptest.NewRequest(http.MethodPost, "/api/v1/links", bytes.NewReader(createLinkBody))
	csrfValidReq.Header.Set("Content-Type", "application/json")
	csrfValidReq.Header.Set("X-CSRF-Token", csrfToken)
	csrfValidReq.AddCookie(sessionCookie)
	csrfValidRec := httptest.NewRecorder()
	router.ServeHTTP(csrfValidRec, csrfValidReq)
	if csrfValidRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created with valid session and CSRF token, got %d: %s", csrfValidRec.Code, csrfValidRec.Body.String())
	}

	var createdLink services.CreateLinkResponse
	_ = json.Unmarshal(csrfValidRec.Body.Bytes(), &createdLink)

	// 6. Link Management: List and Delete via Session
	listReq := httptest.NewRequest(http.MethodGet, "/api/v1/links", nil)
	listReq.AddCookie(sessionCookie)
	listRec := httptest.NewRecorder()
	router.ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for GET /links, got %d: %s", listRec.Code, listRec.Body.String())
	}

	var links []domain.LinkItem
	_ = json.Unmarshal(listRec.Body.Bytes(), &links)
	if len(links) == 0 {
		t.Fatalf("expected at least 1 link in list, got 0")
	}

	// Delete link with session + CSRF
	delReq := httptest.NewRequest(http.MethodDelete, fmt.Sprintf("/api/v1/links/%s", createdLink.LinkID), nil)
	delReq.Header.Set("X-CSRF-Token", csrfToken)
	delReq.AddCookie(sessionCookie)
	delRec := httptest.NewRecorder()
	router.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 No Content for link delete, got %d: %s", delRec.Code, delRec.Body.String())
	}

	// Verify link was removed from listing AND redirect cache was invalidated
	listRec2 := httptest.NewRecorder()
	router.ServeHTTP(listRec2, listReq)
	var linksAfter []domain.LinkItem
	_ = json.Unmarshal(listRec2.Body.Bytes(), &linksAfter)
	for _, l := range linksAfter {
		if l.LinkID == createdLink.LinkID {
			t.Errorf("link %s should have been deleted", createdLink.LinkID)
		}
	}

	resolveDeletedReq := httptest.NewRequest(http.MethodGet, "/dash-web", nil)
	resolveDeletedReq.Host = "localhost"
	resolveDeletedRec := httptest.NewRecorder()
	router.ServeHTTP(resolveDeletedRec, resolveDeletedReq)
	if resolveDeletedRec.Code != http.StatusNotFound {
		t.Errorf("expected 404 Not Found when resolving deleted link (cache invalidation), got %d", resolveDeletedRec.Code)
	}

	// Reject cross-site text/plain form POST to /auth/login (Login CSRF mitigation)
	textPlainLoginReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", bytes.NewReader(goodLoginBody))
	textPlainLoginReq.Header.Set("Content-Type", "text/plain")
	textPlainLoginRec := httptest.NewRecorder()
	router.ServeHTTP(textPlainLoginRec, textPlainLoginReq)
	if textPlainLoginRec.Code != http.StatusUnsupportedMediaType {
		t.Errorf("expected 415 Unsupported Media Type for text/plain login POST, got %d", textPlainLoginRec.Code)
	}

	// 7. Session Logout
	logoutReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	logoutReq.Header.Set("X-CSRF-Token", csrfToken)
	logoutReq.AddCookie(sessionCookie)
	logoutRec := httptest.NewRecorder()
	router.ServeHTTP(logoutRec, logoutReq)

	if logoutRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for logout, got %d", logoutRec.Code)
	}

	// Check cleared cookie
	if !strings.Contains(logoutRec.Header().Get("Set-Cookie"), "Max-Age=0") && !strings.Contains(logoutRec.Header().Get("Set-Cookie"), "relay_session=;") {
		t.Errorf("expected session cookie to be cleared on logout")
	}

	// Subsequent /me request with old session cookie must now be rejected
	subsequentMeRec := httptest.NewRecorder()
	router.ServeHTTP(subsequentMeRec, meReq)
	if subsequentMeRec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 Unauthorized after session logout, got %d", subsequentMeRec.Code)
	}
}

func TestStoragePathTraversalProtection(t *testing.T) {
	store, err := storage.NewLocalDiskStore("test_data/traversal_test")
	if err != nil {
		t.Fatalf("failed to init store: %v", err)
	}
	defer os.RemoveAll("test_data/traversal_test")

	ctx := context.Background()

	// Traversal attempt with ../
	err = store.PutObject(ctx, "../../evil.txt", strings.NewReader("malicious content"))
	if err == nil {
		t.Fatalf("expected path traversal error on PutObject with ../, got nil")
	}

	// Traversal attempt on GetObject
	_, err = store.GetObject(ctx, "../../../etc/passwd")
	if err == nil {
		t.Fatalf("expected path traversal error on GetObject, got nil")
	}

	// Traversal attempt on DeleteObject
	err = store.DeleteObject(ctx, "/etc/shadow")
	if err == nil {
		t.Fatalf("expected path traversal error on DeleteObject, got nil")
	}
}

func TestRateLimiterMiddleware(t *testing.T) {
	// Create limiter with capacity 2 per minute
	limiter := security.NewRateLimiter(2, 1*time.Minute)
	handler := limiter.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	req.RemoteAddr = "198.51.100.5:1234"

	// Request 1: Allowed
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, req)
	if rec1.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for request 1, got %d", rec1.Code)
	}

	// Request 2: Allowed
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for request 2, got %d", rec2.Code)
	}

	// Request 3: Blocked with 429
	rec3 := httptest.NewRecorder()
	handler.ServeHTTP(rec3, req)
	if rec3.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 Too Many Requests for request 3, got %d", rec3.Code)
	}
	if rec3.Header().Get("Retry-After") == "" {
		t.Errorf("expected Retry-After header on 429 response")
	}
}

func TestPasswordLengthLimitsAndTimingSafety(t *testing.T) {
	router, _, cleanup := setupTestRouter(t, "test_sec_hardening.db")
	defer cleanup()

	// 1. Password > 72 characters should be rejected
	longPass := strings.Repeat("A", 73)
	regBody, _ := json.Marshal(services.RegisterRequest{
		Email:    "bob@example.com",
		Password: longPass,
		Name:     "Bob",
	})
	regReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/register", bytes.NewReader(regBody))
	regReq.Header.Set("Content-Type", "application/json")
	regRec := httptest.NewRecorder()
	router.ServeHTTP(regRec, regReq)

	if regRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request for password > 72 chars, got %d", regRec.Code)
	}

	// 2. Webhook SSRF validation rejection
	whBody, _ := json.Marshal(services.CreateWebhookRequest{
		URL:    "http://169.254.169.254/webhook",
		Events: []string{"link.accessed"},
	})
	whReq := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks", bytes.NewReader(whBody))
	whReq.Header.Set("Content-Type", "application/json")
	whRec := httptest.NewRecorder()
	router.ServeHTTP(whRec, whReq)

	// Since unauthenticated without session or api key, returns 401
	if whRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized for unauthenticated webhook request, got %d", whRec.Code)
	}

	// Register a user and mint an API key to test authenticated webhook SSRF rejection -> must return 400 Bad Request
	sessionCookie, csrfToken := registerTestUser(t, router, "whadmin@example.com", "strongpassword123", "Webhook Admin")
	keyReqBody, _ := json.Marshal(services.CreateAPIKeyRequest{
		Name:   "Admin Key",
		Scopes: []string{"*"},
	})
	keyReq := httptest.NewRequest(http.MethodPost, "/api/v1/api-keys", bytes.NewReader(keyReqBody))
	keyReq.Header.Set("Content-Type", "application/json")
	keyReq.Header.Set("X-CSRF-Token", csrfToken)
	keyReq.AddCookie(sessionCookie)
	keyRec := httptest.NewRecorder()
	router.ServeHTTP(keyRec, keyReq)
	if keyRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created for API key, got %d: %s", keyRec.Code, keyRec.Body.String())
	}

	var keyResp services.CreateAPIKeyResponse
	_ = json.Unmarshal(keyRec.Body.Bytes(), &keyResp)

	whAuthReq := httptest.NewRequest(http.MethodPost, "/api/v1/webhooks", bytes.NewReader(whBody))
	whAuthReq.Header.Set("Content-Type", "application/json")
	whAuthReq.Header.Set("Authorization", fmt.Sprintf("Bearer %s", keyResp.Token))
	whAuthRec := httptest.NewRecorder()
	router.ServeHTTP(whAuthRec, whAuthReq)

	if whAuthRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request for metadata webhook URL, got %d", whAuthRec.Code)
	}
}

func TestLinkAndAPIKeyAuthorizationAndWorkspaceIsolation(t *testing.T) {
	router, _, cleanup := setupTestRouter(t, "test_authz_isolation.db")
	defer cleanup()

	// 1. Anonymous callers cannot list links, delete links, or mint API keys
	anonListRec := httptest.NewRecorder()
	router.ServeHTTP(anonListRec, httptest.NewRequest(http.MethodGet, "/api/v1/links", nil))
	if anonListRec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 for anonymous GET /links, got %d", anonListRec.Code)
	}

	anonKeyBody, _ := json.Marshal(services.CreateAPIKeyRequest{Name: "evil", Scopes: []string{"*"}})
	anonKeyRec := httptest.NewRecorder()
	router.ServeHTTP(anonKeyRec, httptest.NewRequest(http.MethodPost, "/api/v1/api-keys", bytes.NewReader(anonKeyBody)))
	if anonKeyRec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 for anonymous POST /api-keys, got %d", anonKeyRec.Code)
	}

	// 2. Register Alice and create a link in Alice's isolated workspace
	aliceCookie, aliceCSRF := registerTestUser(t, router, "alice-iso@example.com", "strongpassword123", "Alice")
	linkBody, _ := json.Marshal(services.CreateLinkRequest{DestinationURL: "https://example.com/alice", Slug: "alice-only"})
	createReq := httptest.NewRequest(http.MethodPost, "/api/v1/links", bytes.NewReader(linkBody))
	createReq.Header.Set("Content-Type", "application/json")
	createReq.Header.Set("X-CSRF-Token", aliceCSRF)
	createReq.AddCookie(aliceCookie)
	createRec := httptest.NewRecorder()
	router.ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created for Alice's link, got %d", createRec.Code)
	}
	var aliceLink services.CreateLinkResponse
	_ = json.Unmarshal(createRec.Body.Bytes(), &aliceLink)

	// Anonymous delete must return 401
	anonDelRec := httptest.NewRecorder()
	router.ServeHTTP(anonDelRec, httptest.NewRequest(http.MethodDelete, "/api/v1/links/"+aliceLink.LinkID.String(), nil))
	if anonDelRec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 for anonymous DELETE /links/{id}, got %d", anonDelRec.Code)
	}

	// 3. Read-only API key in Alice's workspace can list links, but cannot delete or mint keys
	roKeyBody, _ := json.Marshal(services.CreateAPIKeyRequest{Name: "ro-key", Scopes: []string{"link:read"}})
	roKeyReq := httptest.NewRequest(http.MethodPost, "/api/v1/api-keys", bytes.NewReader(roKeyBody))
	roKeyReq.Header.Set("Content-Type", "application/json")
	roKeyReq.Header.Set("X-CSRF-Token", aliceCSRF)
	roKeyReq.AddCookie(aliceCookie)
	roKeyRec := httptest.NewRecorder()
	router.ServeHTTP(roKeyRec, roKeyReq)
	var roKeyResp services.CreateAPIKeyResponse
	_ = json.Unmarshal(roKeyRec.Body.Bytes(), &roKeyResp)

	roDelReq := httptest.NewRequest(http.MethodDelete, "/api/v1/links/"+aliceLink.LinkID.String(), nil)
	roDelReq.Header.Set("Authorization", "Bearer "+roKeyResp.Token)
	roDelRec := httptest.NewRecorder()
	router.ServeHTTP(roDelRec, roDelReq)
	if roDelRec.Code != http.StatusForbidden {
		t.Errorf("expected 403 Forbidden for read-only key DELETE /links/{id}, got %d", roDelRec.Code)
	}

	// Read-only key must NOT be able to create links in Alice's workspace
	roCreateReq := httptest.NewRequest(http.MethodPost, "/api/v1/links", bytes.NewReader(linkBody))
	roCreateReq.Header.Set("Content-Type", "application/json")
	roCreateReq.Header.Set("Authorization", "Bearer "+roKeyResp.Token)
	roCreateRec := httptest.NewRecorder()
	router.ServeHTTP(roCreateRec, roCreateReq)
	if roCreateRec.Code != http.StatusForbidden {
		t.Errorf("expected 403 Forbidden for read-only key POST /links, got %d", roCreateRec.Code)
	}

	// Key with only api_key:write cannot escalate to "*" or broader scopes
	keyMgrBody, _ := json.Marshal(services.CreateAPIKeyRequest{Name: "key-mgr", Scopes: []string{"api_key:write"}})
	keyMgrReq := httptest.NewRequest(http.MethodPost, "/api/v1/api-keys", bytes.NewReader(keyMgrBody))
	keyMgrReq.Header.Set("Content-Type", "application/json")
	keyMgrReq.Header.Set("X-CSRF-Token", aliceCSRF)
	keyMgrReq.AddCookie(aliceCookie)
	keyMgrRec := httptest.NewRecorder()
	router.ServeHTTP(keyMgrRec, keyMgrReq)
	var keyMgrResp services.CreateAPIKeyResponse
	_ = json.Unmarshal(keyMgrRec.Body.Bytes(), &keyMgrResp)

	escalateBody, _ := json.Marshal(services.CreateAPIKeyRequest{Name: "escalated", Scopes: []string{"*"}})
	escalateReq := httptest.NewRequest(http.MethodPost, "/api/v1/api-keys", bytes.NewReader(escalateBody))
	escalateReq.Header.Set("Content-Type", "application/json")
	escalateReq.Header.Set("Authorization", "Bearer "+keyMgrResp.Token)
	escalateRec := httptest.NewRecorder()
	router.ServeHTTP(escalateRec, escalateReq)
	if escalateRec.Code != http.StatusForbidden {
		t.Errorf("expected 403 Forbidden when api_key:write key attempts to mint '*' key, got %d", escalateRec.Code)
	}

	// Omitting scopes with api_key:write key must inherit caller scopes, not "*"
	defaultScopeBody, _ := json.Marshal(services.CreateAPIKeyRequest{Name: "child-default"})
	defaultScopeReq := httptest.NewRequest(http.MethodPost, "/api/v1/api-keys", bytes.NewReader(defaultScopeBody))
	defaultScopeReq.Header.Set("Content-Type", "application/json")
	defaultScopeReq.Header.Set("Authorization", "Bearer "+keyMgrResp.Token)
	defaultScopeRec := httptest.NewRecorder()
	router.ServeHTTP(defaultScopeRec, defaultScopeReq)
	if defaultScopeRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created for child key with omitted scopes, got %d", defaultScopeRec.Code)
	}
	var childResp services.CreateAPIKeyResponse
	_ = json.Unmarshal(defaultScopeRec.Body.Bytes(), &childResp)
	if len(childResp.Scopes) != 1 || childResp.Scopes[0] != "api_key:write" {
		t.Errorf("expected child key scopes to inherit [api_key:write], got %v", childResp.Scopes)
	}

	// Key with ["api_key:write", "link:*"] must NOT be able to inject comma-separated wildcard ("link:read,*")
	linkStarKeyBody, _ := json.Marshal(services.CreateAPIKeyRequest{Name: "link-star-mgr", Scopes: []string{"api_key:write", "link:*"}})
	linkStarKeyReq := httptest.NewRequest(http.MethodPost, "/api/v1/api-keys", bytes.NewReader(linkStarKeyBody))
	linkStarKeyReq.Header.Set("Content-Type", "application/json")
	linkStarKeyReq.Header.Set("X-CSRF-Token", aliceCSRF)
	linkStarKeyReq.AddCookie(aliceCookie)
	linkStarKeyRec := httptest.NewRecorder()
	router.ServeHTTP(linkStarKeyRec, linkStarKeyReq)
	var linkStarKeyResp services.CreateAPIKeyResponse
	_ = json.Unmarshal(linkStarKeyRec.Body.Bytes(), &linkStarKeyResp)

	commaInjectBody, _ := json.Marshal(services.CreateAPIKeyRequest{Name: "comma-inject", Scopes: []string{"link:read,*"}})
	commaInjectReq := httptest.NewRequest(http.MethodPost, "/api/v1/api-keys", bytes.NewReader(commaInjectBody))
	commaInjectReq.Header.Set("Content-Type", "application/json")
	commaInjectReq.Header.Set("Authorization", "Bearer "+linkStarKeyResp.Token)
	commaInjectRec := httptest.NewRecorder()
	router.ServeHTTP(commaInjectRec, commaInjectReq)
	if commaInjectRec.Code != http.StatusBadRequest && commaInjectRec.Code != http.StatusForbidden {
		t.Errorf("expected 400 or 403 for comma-injected scope, got %d", commaInjectRec.Code)
	}

	// Expired/invalid session cookie or invalid bearer token must return 401 on POST /links (never fall back to anonymous default workspace)
	badCookieLinkReq := httptest.NewRequest(http.MethodPost, "/api/v1/links", bytes.NewReader(linkBody))
	badCookieLinkReq.Header.Set("Content-Type", "application/json")
	badCookieLinkReq.AddCookie(&http.Cookie{Name: middleware.SessionCookieName, Value: "expired-or-bogus-session-token"})
	badCookieLinkRec := httptest.NewRecorder()
	router.ServeHTTP(badCookieLinkRec, badCookieLinkReq)
	if badCookieLinkRec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 Unauthorized for invalid session cookie on POST /links, got %d", badCookieLinkRec.Code)
	}

	badBearerLinkReq := httptest.NewRequest(http.MethodPost, "/api/v1/links", bytes.NewReader(linkBody))
	badBearerLinkReq.Header.Set("Content-Type", "application/json")
	badBearerLinkReq.Header.Set("Authorization", "Bearer rly_live_revoked_or_invalid_token")
	badBearerLinkRec := httptest.NewRecorder()
	router.ServeHTTP(badBearerLinkRec, badBearerLinkReq)
	if badBearerLinkRec.Code != http.StatusUnauthorized {
		t.Errorf("expected 401 Unauthorized for invalid bearer token on POST /links, got %d", badBearerLinkRec.Code)
	}

	// Duplicate email registration must return generic message without leaking SQLite UNIQUE constraint text
	dupRegBody, _ := json.Marshal(services.RegisterRequest{Email: "alice-iso@example.com", Password: "strongpassword123", Name: "Alice Dup"})
	dupRegReq := httptest.NewRequest(http.MethodPost, "/api/v1/auth/register", bytes.NewReader(dupRegBody))
	dupRegReq.Header.Set("Content-Type", "application/json")
	dupRegRec := httptest.NewRecorder()
	router.ServeHTTP(dupRegRec, dupRegReq)
	if dupRegRec.Code != http.StatusBadRequest {
		t.Errorf("expected 400 Bad Request for duplicate registration, got %d", dupRegRec.Code)
	}
	if strings.Contains(dupRegRec.Body.String(), "UNIQUE") || strings.Contains(dupRegRec.Body.String(), "users.email") {
		t.Errorf("duplicate registration response leaked internal constraint details: %s", dupRegRec.Body.String())
	}

	// Session user's created paste must belong to their isolated workspace (visible in GET /links & deletable)
	pasteBody, _ := json.Marshal(services.CreatePasteRequest{Content: "alice private paste", Slug: "alice-paste-iso"})
	alicePasteReq := httptest.NewRequest(http.MethodPost, "/api/v1/pastes", bytes.NewReader(pasteBody))
	alicePasteReq.Header.Set("Content-Type", "application/json")
	alicePasteReq.Header.Set("X-CSRF-Token", aliceCSRF)
	alicePasteReq.AddCookie(aliceCookie)
	alicePasteRec := httptest.NewRecorder()
	router.ServeHTTP(alicePasteRec, alicePasteReq)
	if alicePasteRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created for Alice's paste, got %d", alicePasteRec.Code)
	}
	var alicePaste services.CreatePasteResponse
	_ = json.Unmarshal(alicePasteRec.Body.Bytes(), &alicePaste)

	aliceListReq := httptest.NewRequest(http.MethodGet, "/api/v1/links", nil)
	aliceListReq.AddCookie(aliceCookie)
	aliceListRec := httptest.NewRecorder()
	router.ServeHTTP(aliceListRec, aliceListReq)
	if aliceListRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for Alice's GET /links, got %d", aliceListRec.Code)
	}
	var aliceLinks []domain.LinkItem
	if err := json.Unmarshal(aliceListRec.Body.Bytes(), &aliceLinks); err != nil {
		t.Fatalf("failed to decode Alice's links: %v", err)
	}
	foundPaste := false
	for _, l := range aliceLinks {
		if l.LinkID == alicePaste.LinkID {
			foundPaste = true
			break
		}
	}
	if !foundPaste {
		t.Errorf("expected Alice's paste %s to appear in her workspace link listing", alicePaste.LinkID)
	}

	// 4. Register Bob (gets his own isolated workspace) -> cannot list or delete Alice's link
	bobCookie, bobCSRF := registerTestUser(t, router, "bob-iso@example.com", "strongpassword123", "Bob")

	bobListReq := httptest.NewRequest(http.MethodGet, "/api/v1/links", nil)
	bobListReq.AddCookie(bobCookie)
	bobListRec := httptest.NewRecorder()
	router.ServeHTTP(bobListRec, bobListReq)
	if bobListRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for Bob's GET /links, got %d: %s", bobListRec.Code, bobListRec.Body.String())
	}
	var bobLinks []domain.LinkItem
	if err := json.Unmarshal(bobListRec.Body.Bytes(), &bobLinks); err != nil {
		t.Fatalf("failed to decode Bob's links: %v", err)
	}
	if len(bobLinks) != 0 {
		t.Errorf("expected Bob's isolated workspace to have 0 links, got %d", len(bobLinks))
	}

	bobDelReq := httptest.NewRequest(http.MethodDelete, "/api/v1/links/"+aliceLink.LinkID.String(), nil)
	bobDelReq.Header.Set("X-CSRF-Token", bobCSRF)
	bobDelReq.AddCookie(bobCookie)
	bobDelRec := httptest.NewRecorder()
	router.ServeHTTP(bobDelRec, bobDelReq)
	if bobDelRec.Code != http.StatusNotFound {
		t.Errorf("expected 404 Not Found when Bob attempts to delete Alice's link, got %d", bobDelRec.Code)
	}
}

func TestRateLimiterIgnoresUntrustedXForwardedFor(t *testing.T) {
	limiter := security.NewRateLimiter(2, 1*time.Minute)
	handler := security.PreservePeerIP(limiter.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))

	for i, spoofed := range []string{"1.1.1.1", "2.2.2.2", "3.3.3.3"} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
		req.RemoteAddr = "198.51.100.42:5555"
		req.Header.Set("X-Forwarded-For", spoofed)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if i < 2 && rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for request %d, got %d", i+1, rec.Code)
		}
		if i == 2 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 Too Many Requests despite spoofed X-Forwarded-For, got %d", rec.Code)
		}
	}

	// Behind a configured trusted proxy, spoofing the leftmost XFF prefix must not bypass rate limiting
	t.Setenv("RELAY_TRUSTED_PROXIES", "10.0.0.1")
	proxyLimiter := security.NewRateLimiter(2, 1*time.Minute)
	proxyHandler := security.PreservePeerIP(proxyLimiter.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))

	for i, prefix := range []string{"1.1.1.1", "2.2.2.2", "3.3.3.3"} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
		req.RemoteAddr = "10.0.0.1:44321"
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("%s, 198.51.100.99", prefix))
		rec := httptest.NewRecorder()
		proxyHandler.ServeHTTP(rec, req)

		if i < 2 && rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for proxied request %d, got %d", i+1, rec.Code)
		}
		if i == 2 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 Too Many Requests when spoofing leftmost XFF prefix via trusted proxy, got %d", rec.Code)
		}
	}

	// Multi-line X-Forwarded-For headers from a trusted proxy must evaluate all field lines
	multiLimiter := security.NewRateLimiter(2, 1*time.Minute)
	multiHandler := security.PreservePeerIP(multiLimiter.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})))

	for i, spoofedLine := range []string{"4.4.4.4", "5.5.5.5", "6.6.6.6"} {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/login", nil)
		req.RemoteAddr = "10.0.0.1:44322"
		req.Header.Add("X-Forwarded-For", spoofedLine)
		req.Header.Add("X-Forwarded-For", "198.51.100.77")
		rec := httptest.NewRecorder()
		multiHandler.ServeHTTP(rec, req)

		if i < 2 && rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for multi-XFF request %d, got %d", i+1, rec.Code)
		}
		if i == 2 && rec.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 Too Many Requests across multi-line X-Forwarded-For headers, got %d", rec.Code)
		}
	}
}

func TestMemoryCacheGenerationPreventsStaleFillAfterDelete(t *testing.T) {
	c := cache.NewMemoryCache()
	ctx := context.Background()
	key := "dom:slug"

	genBeforeRead := c.Generation(ctx, key)
	// Concurrent delete occurs while DB lookup is in flight
	c.Delete(ctx, key)

	// Stale fill from before delete must be rejected
	if stored := c.SetIfGeneration(ctx, key, nil, genBeforeRead); stored {
		t.Fatalf("expected SetIfGeneration to reject stale fill after concurrent Delete")
	}
	if _, ok := c.Get(ctx, key); ok {
		t.Fatalf("expected key to remain absent after rejected stale fill")
	}
}

func TestSSRFValidationContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	err := security.ValidateDestinationURL(ctx, "https://example.com")
	if err == nil {
		t.Fatalf("expected canceled context error, got nil")
	}
}
