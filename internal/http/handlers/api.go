package handlers

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/relay/relay/internal/core/domain"
	"github.com/relay/relay/internal/core/services"
	"github.com/relay/relay/internal/http/middleware"
	"github.com/relay/relay/internal/platform/security"
)

func principalIdentity(r *http.Request) (uuid.UUID, *uuid.UUID) {
	if sess := middleware.GetSessionFromContext(r.Context()); sess != nil {
		uid := sess.UserID
		return sess.WorkspaceID, &uid
	}
	if apiKey := middleware.GetAPIKeyFromContext(r.Context()); apiKey != nil {
		kid := apiKey.ID
		return apiKey.WorkspaceID, &kid
	}
	return uuid.Nil, nil
}

// authorizedWorkspaceForCreate returns the workspace and actor for resource creation.
// Anonymous callers (no credentials presented) are permitted and fall back to the default workspace.
// If credentials were presented (Authorization header or session cookie) but no principal resolved,
// statusCode is 401 Unauthorized. If authenticated without any required scope, statusCode is 403 Forbidden.
func authorizedWorkspaceForCreate(r *http.Request, requiredScopes ...string) (uuid.UUID, *uuid.UUID, string, int) {
	if sess := middleware.GetSessionFromContext(r.Context()); sess != nil {
		allowed := false
		for _, scope := range requiredScopes {
			if domain.RoleHasScope(sess.Role, scope) {
				allowed = true
				break
			}
		}
		if !allowed {
			return uuid.Nil, nil, "user", http.StatusForbidden
		}
		uid := sess.UserID
		return sess.WorkspaceID, &uid, "user", 0
	}
	if apiKey := middleware.GetAPIKeyFromContext(r.Context()); apiKey != nil {
		allowed := false
		for _, scope := range requiredScopes {
			if apiKey.HasScope(scope) {
				allowed = true
				break
			}
		}
		if !allowed {
			return uuid.Nil, nil, "api_key", http.StatusForbidden
		}
		kid := apiKey.ID
		return apiKey.WorkspaceID, &kid, "api_key", 0
	}
	if r.Header.Get("Authorization") != "" {
		return uuid.Nil, nil, "api_key", http.StatusUnauthorized
	}
	if c, err := r.Cookie(middleware.SessionCookieName); err == nil && c.Value != "" {
		return uuid.Nil, nil, "user", http.StatusUnauthorized
	}
	return uuid.Nil, nil, "anonymous", 0
}

func writeCreateAuthError(w http.ResponseWriter, statusCode int, forbiddenMsg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	if statusCode == http.StatusUnauthorized {
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized: invalid or expired credentials"})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]string{"error": forbiddenMsg})
}

func isJSONContentType(r *http.Request) bool {
	ct := r.Header.Get("Content-Type")
	if ct == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	return strings.EqualFold(mediaType, "application/json")
}

type APIHandler struct {
	linkService       *services.LinkService
	pasteService      *services.PasteService
	secretService     *services.SecretService
	policyService     *services.PolicyService
	fileService       *services.FileService
	requestService    *services.RequestService
	webhookDispatcher *services.WebhookDispatcher
	authService       *services.AuthService
	auditService      *services.AuditService
	sessionService    *services.SessionService
	oidcService       *services.OIDCService
	workspaceService  *services.WorkspaceService
}

func (h *APIHandler) SetOIDCService(oidc *services.OIDCService) {
	h.oidcService = oidc
}

func NewAPIHandler(
	linkService *services.LinkService,
	pasteService *services.PasteService,
	secretService *services.SecretService,
	policyService *services.PolicyService,
	fileService *services.FileService,
	requestService *services.RequestService,
	webhookDispatcher *services.WebhookDispatcher,
	authService *services.AuthService,
	auditService *services.AuditService,
	sessionService *services.SessionService,
) *APIHandler {
	return &APIHandler{
		linkService:       linkService,
		pasteService:      pasteService,
		secretService:     secretService,
		policyService:     policyService,
		fileService:       fileService,
		requestService:    requestService,
		webhookDispatcher: webhookDispatcher,
		authService:       authService,
		auditService:      auditService,
		sessionService:    sessionService,
	}
}

// POST /api/v1/links
func (h *APIHandler) CreateLink(w http.ResponseWriter, r *http.Request) {
	wsID, _, _, statusCode := authorizedWorkspaceForCreate(r, "link:write", "link:create")
	if statusCode != 0 {
		writeCreateAuthError(w, statusCode, "forbidden: insufficient scope to create links")
		return
	}

	var req services.CreateLinkRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid json body"}`, http.StatusBadRequest)
		return
	}

	if wsID != uuid.Nil {
		req.WorkspaceID = wsID
	}

	resp, err := h.linkService.CreateRedirect(r.Context(), req)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		if errors.Is(err, security.ErrSSRFBlocked) || errors.Is(err, security.ErrInvalidDestinationURL) {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		if errors.Is(err, domain.ErrAlreadyExists) {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "slug already in use"})
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(resp)
}

// POST /api/v1/pastes
func (h *APIHandler) CreatePaste(w http.ResponseWriter, r *http.Request) {
	wsID, actorID, actorType, statusCode := authorizedWorkspaceForCreate(r, "paste:write")
	if statusCode != 0 {
		writeCreateAuthError(w, statusCode, "forbidden: insufficient scope to create pastes")
		return
	}

	var req services.CreatePasteRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid json body"}`, http.StatusBadRequest)
		return
	}

	if wsID != uuid.Nil {
		req.WorkspaceID = wsID
	}

	resp, err := h.pasteService.CreatePaste(r.Context(), req, actorID, actorType)
	if err != nil {
		if errors.Is(err, domain.ErrEmptyPasteContent) {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		if errors.Is(err, domain.ErrAlreadyExists) {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "slug already in use"})
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(resp)
}

// POST /api/v1/secrets
func (h *APIHandler) CreateSecret(w http.ResponseWriter, r *http.Request) {
	wsID, actorID, actorType, statusCode := authorizedWorkspaceForCreate(r, "secret:write")
	if statusCode != 0 {
		writeCreateAuthError(w, statusCode, "forbidden: insufficient scope to create secrets")
		return
	}

	var req services.CreateSecretRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid json body"}`, http.StatusBadRequest)
		return
	}

	if wsID != uuid.Nil {
		req.WorkspaceID = wsID
	}

	resp, err := h.secretService.CreateSecret(r.Context(), req, actorID, actorType)
	if err != nil {
		if errors.Is(err, domain.ErrInvalidSecretPayload) {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		if errors.Is(err, domain.ErrAlreadyExists) {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "slug already in use"})
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(resp)
}

// GET /api/v1/secrets/{slug} (retrieves and consumes single-use secrets)
func (h *APIHandler) GetSecretPayload(w http.ResponseWriter, r *http.Request) {
	slug := chi.URLParam(r, "slug")
	if slug == "" {
		http.NotFound(w, r)
		return
	}

	hostname := r.Host
	if strings.Contains(hostname, ":") {
		hostname = strings.Split(hostname, ":")[0]
	}

	var actorID *uuid.UUID
	actorType := "anonymous"
	if apiKey := middleware.GetAPIKeyFromContext(r.Context()); apiKey != nil {
		actorID = &apiKey.ID
		actorType = "api_key"
	}

	payload, err := h.secretService.FetchAndBurn(r.Context(), hostname, slug, actorID, actorType)
	if err != nil {
		if errors.Is(err, domain.ErrSecretAlreadyConsumed) {
			w.WriteHeader(http.StatusGone) // 410 Gone: burned
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "secret has already been consumed or destroyed"})
			return
		}
		if errors.Is(err, domain.ErrNotFound) || errors.Is(err, domain.ErrExpired) || errors.Is(err, domain.ErrMaxAccessCount) || errors.Is(err, domain.ErrRevoked) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(payload)
}

// GET /p/{slug} and GET /p/{slug}/raw
func (h *APIHandler) GetPasteHandler(w http.ResponseWriter, r *http.Request) {
	slug := chi.URLParam(r, "slug")
	if slug == "" {
		http.NotFound(w, r)
		return
	}

	hostname := r.Host
	if strings.Contains(hostname, ":") {
		hostname = strings.Split(hostname, ":")[0]
	}

	resolved, err := h.pasteService.GetPaste(r.Context(), hostname, slug)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) || errors.Is(err, domain.ErrExpired) || errors.Is(err, domain.ErrMaxAccessCount) || errors.Is(err, domain.ErrRevoked) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	// Check if raw output requested via URL path, query (?raw=true), or Accept header
	isRawPath := strings.HasSuffix(r.URL.Path, "/raw")
	isRawQuery := r.URL.Query().Get("raw") == "true"
	isRawHeader := strings.Contains(r.Header.Get("Accept"), "text/plain")

	if isRawPath || isRawQuery || isRawHeader {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(resolved.Paste.Content))
		return
	}

	// Clean, lightweight human-readable HTML representation
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	title := resolved.Resource.Name
	if title == "" {
		title = fmt.Sprintf("Paste %s", slug)
	}

	escapedContent := html.EscapeString(resolved.Paste.Content)
	langLabel := string(resolved.Paste.Format)
	if resolved.Paste.Language != "" {
		langLabel = resolved.Paste.Language
	}

	htmlPage := fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>%s - Relay</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; background: #0f172a; color: #f8fafc; margin: 0; padding: 2rem; }
  .container { max-width: 900px; margin: 0 auto; background: #1e293b; border-radius: 8px; border: 1px solid #334155; overflow: hidden; box-shadow: 0 4px 6px -1px rgba(0,0,0,0.1); }
  .header { display: flex; justify-content: space-between; align-items: center; padding: 1rem 1.5rem; background: #1e293b; border-bottom: 1px solid #334155; }
  .badge { background: #3b82f6; color: white; padding: 0.25rem 0.5rem; border-radius: 4px; font-size: 0.8rem; font-weight: bold; text-transform: uppercase; }
  .raw-link { color: #38bdf8; text-decoration: none; font-size: 0.875rem; font-weight: 500; }
  .raw-link:hover { text-decoration: underline; }
  pre { margin: 0; padding: 1.5rem; overflow-x: auto; font-family: "SFMono-Regular", Consolas, "Liberation Mono", Menlo, Courier, monospace; font-size: 0.95rem; line-height: 1.5; color: #e2e8f0; }
</style>
</head>
<body>
<div class="container">
  <div class="header">
    <div><strong>%s</strong> &nbsp;<span class="badge">%s</span></div>
    <div><a class="raw-link" href="/p/%s/raw">Raw text</a></div>
  </div>
  <pre><code>%s</code></pre>
</div>
</body>
</html>`, html.EscapeString(title), html.EscapeString(title), html.EscapeString(langLabel), slug, escapedContent)

	_, _ = w.Write([]byte(htmlPage))
}

// POST /api/v1/api-keys
func (h *APIHandler) CreateAPIKey(w http.ResponseWriter, r *http.Request) {
	wsID, actorID := principalIdentity(r)
	if wsID == uuid.Nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
		return
	}

	var req services.CreateAPIKeyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid json body"}`, http.StatusBadRequest)
		return
	}

	for _, scope := range req.Scopes {
		if !domain.IsValidScope(scope) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid scope format: scopes cannot contain commas or whitespace"})
			return
		}
	}

	// Restrict child key scopes so callers cannot mint keys with broader authority than their own
	if sess := middleware.GetSessionFromContext(r.Context()); sess != nil {
		if sess.Role != domain.RoleOwner && sess.Role != domain.RoleAdmin {
			if len(req.Scopes) == 0 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "forbidden: explicit scopes required for non-admin roles"})
				return
			}
			for _, scope := range req.Scopes {
				if scope == "*" || !domain.RoleHasScope(sess.Role, scope) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusForbidden)
					_ = json.NewEncoder(w).Encode(map[string]string{"error": "forbidden: requested scope exceeds caller role permissions"})
					return
				}
			}
		}
	} else if callerKey := middleware.GetAPIKeyFromContext(r.Context()); callerKey != nil {
		if len(req.Scopes) == 0 {
			// Default to caller's own scopes instead of escalating to "*"
			req.Scopes = append([]string(nil), callerKey.Scopes...)
		} else {
			for _, scope := range req.Scopes {
				if !callerKey.CoversScope(scope) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusForbidden)
					_ = json.NewEncoder(w).Encode(map[string]string{"error": "forbidden: requested scope exceeds calling API key permissions"})
					return
				}
			}
		}
	}

	// Always derive workspace from the authenticated principal
	req.WorkspaceID = wsID

	resp, err := h.authService.GenerateAPIKey(r.Context(), req, actorID)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(resp)
}

// POST /api/v1/policies
func (h *APIHandler) CreatePolicy(w http.ResponseWriter, r *http.Request) {
	var req services.CreatePolicyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid json body"}`, http.StatusBadRequest)
		return
	}

	wsID, actorID := principalIdentity(r)
	if wsID != uuid.Nil {
		req.WorkspaceID = &wsID
	}

	policy, err := h.policyService.CreatePolicy(r.Context(), req, actorID)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(policy)
}

// GET /api/v1/policies
func (h *APIHandler) ListPolicies(w http.ResponseWriter, r *http.Request) {
	wsID, _ := principalIdentity(r)
	policies, err := h.policyService.ListPolicies(r.Context(), wsID)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"policies": policies})
}

// POST /api/v1/files (multipart or binary encrypted stream)
func (h *APIHandler) UploadFile(w http.ResponseWriter, r *http.Request) {
	wsID, actorID, _, statusCode := authorizedWorkspaceForCreate(r, "file:write")
	if statusCode != 0 {
		writeCreateAuthError(w, statusCode, "forbidden: insufficient scope to upload files")
		return
	}

	filename := r.Header.Get("X-Relay-Filename")
	if filename == "" {
		filename = "encrypted.bin"
	}

	var nonce []byte
	if nonceHeader := r.Header.Get("X-Relay-Nonce"); nonceHeader != "" {
		if decoded, err := base64.StdEncoding.DecodeString(nonceHeader); err == nil {
			nonce = decoded
		}
	}
	burnAfterRead := strings.EqualFold(r.Header.Get("X-Relay-Burn-After-Read"), "true")

	link, shareURL, err := h.fileService.UploadEncryptedFile(r.Context(), services.CreateFileRequest{
		WorkspaceID:      wsID,
		Filename:         filename,
		ContentType:      r.Header.Get("Content-Type"),
		Nonce:            nonce,
		DestroyAfterRead: burnAfterRead,
	}, r.Body, actorID)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"link_id":  link.ID,
		"slug":     link.Slug,
		"url":      shareURL,
		"filename": filename,
	})
}

// GET /f/{slug} (download encrypted stream)
func (h *APIHandler) DownloadFile(w http.ResponseWriter, r *http.Request) {
	slug := chi.URLParam(r, "slug")
	if slug == "" {
		http.NotFound(w, r)
		return
	}

	hostname := r.Host
	if strings.Contains(hostname, ":") {
		hostname = strings.Split(hostname, ":")[0]
	}

	fileMeta, rc, err := h.fileService.DownloadEncryptedFile(r.Context(), hostname, slug)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) || errors.Is(err, domain.ErrExpired) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}
	defer rc.Close()

	safeFilename := filepath.Base(fileMeta.Filename)
	safeFilename = strings.ReplaceAll(safeFilename, "\"", "")
	safeFilename = strings.ReplaceAll(safeFilename, "\r", "")
	safeFilename = strings.ReplaceAll(safeFilename, "\n", "")
	if safeFilename == "" || safeFilename == "." {
		safeFilename = "download.bin"
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=\"%s\"", safeFilename))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Relay-Filename", safeFilename)
	w.Header().Set("X-Relay-Nonce", base64.StdEncoding.EncodeToString(fileMeta.Nonce))
	w.Header().Set("X-Relay-Checksum", fileMeta.SHA256Hash)
	w.Header().Set("Access-Control-Expose-Headers", "X-Relay-Nonce, X-Relay-Filename, X-Relay-Checksum, Content-Disposition")
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, rc)
}

// POST /api/v1/requests (create request portal)
func (h *APIHandler) CreateRequestPortal(w http.ResponseWriter, r *http.Request) {
	wsID, actorID, _, statusCode := authorizedWorkspaceForCreate(r, "request:write")
	if statusCode != 0 {
		writeCreateAuthError(w, statusCode, "forbidden: insufficient scope to create request portals")
		return
	}

	var input services.CreateRequestPortalInput
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
		http.Error(w, `{"error":"invalid json body"}`, http.StatusBadRequest)
		return
	}

	if wsID != uuid.Nil {
		input.WorkspaceID = wsID
	}

	url, err := h.requestService.CreatePortal(r.Context(), input, actorID)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]string{"url": url})
}

// GET /api/v1/requests/{slug} (fetch portal public key or fulfilled encrypted payload)
func (h *APIHandler) GetRequestPortal(w http.ResponseWriter, r *http.Request) {
	slug := chi.URLParam(r, "slug")
	if slug == "" {
		http.NotFound(w, r)
		return
	}

	hostname := r.Host
	if strings.Contains(hostname, ":") {
		hostname = strings.Split(hostname, ":")[0]
	}

	reqRes, err := h.requestService.GetPortal(r.Context(), hostname, slug)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) || errors.Is(err, domain.ErrExpired) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, `{"error":"internal server error"}`, http.StatusInternalServerError)
		return
	}

	resp := map[string]any{
		"resource_id": reqRes.ResourceID,
		"public_key":  reqRes.PublicKey,
		"fulfilled":   reqRes.IsFulfilled(),
	}
	if reqRes.IsFulfilled() {
		resp["submitted_at"] = reqRes.SubmittedAt
		resp["encrypted_payload"] = base64.StdEncoding.EncodeToString(reqRes.EncryptedPayload)
		resp["encrypted_key"] = base64.StdEncoding.EncodeToString(reqRes.EncryptedKey)
		resp["nonce"] = base64.StdEncoding.EncodeToString(reqRes.Nonce)
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

// POST /api/v1/requests/{slug}/fulfill (recipient drops credentials)
func (h *APIHandler) FulfillRequest(w http.ResponseWriter, r *http.Request) {
	slug := chi.URLParam(r, "slug")
	var req struct {
		Payload string `json:"payload"`       // Base64
		Key     string `json:"encrypted_key"` // Base64
		Nonce   string `json:"nonce"`         // Base64
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid json body"}`, http.StatusBadRequest)
		return
	}

	hostname := r.Host
	if strings.Contains(hostname, ":") {
		hostname = strings.Split(hostname, ":")[0]
	}

	payload, _ := base64.StdEncoding.DecodeString(req.Payload)
	encKey, _ := base64.StdEncoding.DecodeString(req.Key)
	nonce, _ := base64.StdEncoding.DecodeString(req.Nonce)

	err := h.requestService.SubmitSecretToPortal(r.Context(), hostname, slug, payload, encKey, nonce)
	if err != nil {
		if errors.Is(err, domain.ErrRequestAlreadyFulfilled) {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "request portal has already been fulfilled"})
			return
		}
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "fulfilled"})
}

// POST /api/v1/webhooks
func (h *APIHandler) CreateWebhook(w http.ResponseWriter, r *http.Request) {
	var req services.CreateWebhookRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid json body"}`, http.StatusBadRequest)
		return
	}

	if wsID, _ := principalIdentity(r); wsID != uuid.Nil {
		req.WorkspaceID = &wsID
	}

	wh, err := h.webhookDispatcher.RegisterWebhook(r.Context(), req)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		if errors.Is(err, security.ErrSSRFBlocked) || errors.Is(err, security.ErrInvalidDestinationURL) {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(wh)
}

// GET /api/v1/audit
func (h *APIHandler) ListAuditLogs(w http.ResponseWriter, r *http.Request) {
	wsID, _ := principalIdentity(r)
	events, err := h.auditService.ListEvents(r.Context(), wsID, 50)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"events": events})
}

// Root redirect handler (GET /{slug})
func (h *APIHandler) RedirectHandler(w http.ResponseWriter, r *http.Request) {
	slug := chi.URLParam(r, "slug")
	if slug == "" {
		http.NotFound(w, r)
		return
	}

	hostname := r.Host
	if strings.Contains(hostname, ":") {
		hostname = strings.Split(hostname, ":")[0]
	}

	clientIP := r.RemoteAddr
	if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
		clientIP = strings.TrimSpace(strings.Split(fwd, ",")[0])
	}
	if host, _, err := net.SplitHostPort(clientIP); err == nil {
		clientIP = host
	}

	userAgent := r.UserAgent()
	referer := r.Referer()
	queryString := r.URL.RawQuery

	dest, code, err := h.linkService.ResolveAndTrack(r.Context(), hostname, slug, clientIP, userAgent, referer, queryString)
	if err != nil {
		if errors.Is(err, domain.ErrPolicyDenied) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"access forbidden by policy"}`))
			return
		}
		if errors.Is(err, domain.ErrNotFound) || errors.Is(err, domain.ErrExpired) || errors.Is(err, domain.ErrMaxAccessCount) || errors.Is(err, domain.ErrRevoked) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	http.Redirect(w, r, dest, code)
}

func (h *APIHandler) HealthLive(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"live"}`))
}

func (h *APIHandler) HealthReady(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"status":"ready"}`))
}

// POST /api/v1/auth/register
func (h *APIHandler) Register(w http.ResponseWriter, r *http.Request) {
	if !isJSONContentType(r) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnsupportedMediaType)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "content-type must be application/json"})
		return
	}

	var req services.RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid json body"}`, http.StatusBadRequest)
		return
	}

	user, sess, rawToken, err := h.sessionService.Register(r.Context(), req, r.RemoteAddr, r.UserAgent())
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		if errors.Is(err, domain.ErrValidation) {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": strings.TrimPrefix(err.Error(), domain.ErrValidation.Error()+": ")})
			return
		}
		if errors.Is(err, domain.ErrRegistrationFailed) {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "registration failed"})
			return
		}
		slog.Error("user registration failed", "err", err)
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "internal server error"})
		return
	}

	var csrfToken string
	if sess != nil {
		middleware.SetSessionCookie(w, r, rawToken, sess.ExpiresAt)
		csrfToken = sess.CSRFToken
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"user":                        user,
		"csrf_token":                  csrfToken,
		"email_verification_required": h.sessionService.RequireEmailVerification(),
	})
}

// POST /api/v1/auth/login
func (h *APIHandler) Login(w http.ResponseWriter, r *http.Request) {
	if !isJSONContentType(r) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnsupportedMediaType)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "content-type must be application/json"})
		return
	}

	var req services.LoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid json body"}`, http.StatusBadRequest)
		return
	}

	sess, rawToken, user, err := h.sessionService.Login(r.Context(), req.Email, req.Password, r.RemoteAddr, r.UserAgent())
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		if errors.Is(err, domain.ErrInvalidPassword) {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid email or password"})
			return
		}
		if errors.Is(err, domain.ErrEmailNotVerified) {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "email address not verified"})
			return
		}
		slog.Error("user login failed", "err", err)
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "authentication failed"})
		return
	}

	middleware.SetSessionCookie(w, r, rawToken, sess.ExpiresAt)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"user":       user,
		"csrf_token": sess.CSRFToken,
	})
}

// GET /api/v1/auth/verify-email?token=... or POST /api/v1/auth/verify-email
func (h *APIHandler) VerifyEmail(w http.ResponseWriter, r *http.Request) {
	var token string
	if r.Method == http.MethodGet {
		token = strings.TrimSpace(r.URL.Query().Get("token"))
	} else {
		if !isJSONContentType(r) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnsupportedMediaType)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "content-type must be application/json"})
			return
		}
		var req struct {
			Token string `json:"token"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, `{"error":"invalid json body"}`, http.StatusBadRequest)
			return
		}
		token = strings.TrimSpace(req.Token)
	}

	user, err := h.sessionService.VerifyEmail(r.Context(), token)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		if errors.Is(err, domain.ErrInvalidVerificationToken) {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid or expired verification token"})
			return
		}
		slog.Error("email verification failed", "err", err)
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "verification failed"})
		return
	}

	if r.Method == http.MethodGet {
		if redirectTo := strings.TrimSpace(os.Getenv("RELAY_EMAIL_VERIFY_REDIRECT_URL")); redirectTo != "" {
			http.Redirect(w, r, redirectTo, http.StatusFound)
			return
		}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status": "verified",
		"user":   user,
	})
}

// POST /api/v1/auth/resend-verification
func (h *APIHandler) ResendVerification(w http.ResponseWriter, r *http.Request) {
	if !isJSONContentType(r) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnsupportedMediaType)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "content-type must be application/json"})
		return
	}

	var req struct {
		Email string `json:"email"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		http.Error(w, `{"error":"invalid json body"}`, http.StatusBadRequest)
		return
	}

	email := strings.TrimSpace(req.Email)
	if email == "" {
		if user := middleware.GetUserFromContext(r.Context()); user != nil {
			email = user.Email
		}
	}

	if err := h.sessionService.ResendVerificationEmail(r.Context(), email); err != nil {
		w.Header().Set("Content-Type", "application/json")
		if errors.Is(err, domain.ErrValidation) {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid email address"})
			return
		}
		slog.Error("resend verification failed", "err", err)
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "failed to resend verification email"})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "verification_sent"})
}

// POST /api/v1/auth/logout
func (h *APIHandler) Logout(w http.ResponseWriter, r *http.Request) {
	sess := middleware.GetSessionFromContext(r.Context())
	if sess != nil {
		if err := h.sessionService.Logout(r.Context(), sess.ID); err != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "failed to revoke session"})
			return
		}
	}

	middleware.ClearSessionCookie(w, r)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "logged_out"})
}

// GET /api/v1/auth/me
func (h *APIHandler) Me(w http.ResponseWriter, r *http.Request) {
	user := middleware.GetUserFromContext(r.Context())
	sess := middleware.GetSessionFromContext(r.Context())
	if user == nil || sess == nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"user":         user,
		"workspace_id": sess.WorkspaceID,
		"csrf_token":   sess.CSRFToken,
		"expires_at":   sess.ExpiresAt,
	})
}

// GET /api/v1/links
func (h *APIHandler) ListLinks(w http.ResponseWriter, r *http.Request) {
	wsID, _ := principalIdentity(r)
	if wsID == uuid.Nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
		return
	}

	links, err := h.linkService.ListLinks(r.Context(), wsID)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	if links == nil {
		links = []domain.LinkItem{}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(links)
}

// DELETE /api/v1/links/{id}
func (h *APIHandler) DeleteLink(w http.ResponseWriter, r *http.Request) {
	wsID, _ := principalIdentity(r)
	if wsID == uuid.Nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
		return
	}

	idStr := chi.URLParam(r, "id")
	id, err := uuid.Parse(idStr)
	if err != nil {
		http.Error(w, `{"error":"invalid link id"}`, http.StatusBadRequest)
		return
	}

	if err := h.linkService.DeleteLink(r.Context(), wsID, id); err != nil {
		w.Header().Set("Content-Type", "application/json")
		if errors.Is(err, domain.ErrNotFound) {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "link not found"})
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// GET /api/v1/links/{id}
func (h *APIHandler) GetLink(w http.ResponseWriter, r *http.Request) {
	wsID, _ := principalIdentity(r)
	if wsID == uuid.Nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
		return
	}

	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		http.Error(w, `{"error":"invalid link id"}`, http.StatusBadRequest)
		return
	}

	item, err := h.linkService.GetLink(r.Context(), wsID, id)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		if errors.Is(err, domain.ErrNotFound) {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "link not found"})
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(item)
}

// PATCH /api/v1/links/{id}
func (h *APIHandler) UpdateLink(w http.ResponseWriter, r *http.Request) {
	wsID, _ := principalIdentity(r)
	if wsID == uuid.Nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
		return
	}

	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		http.Error(w, `{"error":"invalid link id"}`, http.StatusBadRequest)
		return
	}

	var req services.UpdateLinkRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid json body"}`, http.StatusBadRequest)
		return
	}

	updated, err := h.linkService.UpdateLink(r.Context(), wsID, id, req)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		if errors.Is(err, domain.ErrNotFound) {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "link not found"})
			return
		}
		if errors.Is(err, security.ErrSSRFBlocked) || errors.Is(err, security.ErrInvalidDestinationURL) {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(updated)
}

// GET /api/v1/links/{id}/stats
func (h *APIHandler) GetLinkStats(w http.ResponseWriter, r *http.Request) {
	wsID, _ := principalIdentity(r)
	if wsID == uuid.Nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
		return
	}

	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		http.Error(w, `{"error":"invalid link id"}`, http.StatusBadRequest)
		return
	}

	stats, err := h.linkService.GetLinkStats(r.Context(), wsID, id, 50)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		if errors.Is(err, domain.ErrNotFound) {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "link not found"})
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(stats)
}

// GET /api/v1/api-keys
func (h *APIHandler) ListAPIKeys(w http.ResponseWriter, r *http.Request) {
	wsID, _ := principalIdentity(r)
	if wsID == uuid.Nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
		return
	}

	keys, err := h.authService.ListAPIKeys(r.Context(), wsID)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	if keys == nil {
		keys = []domain.APIKey{}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"api_keys": keys})
}

// DELETE /api/v1/api-keys/{id}
func (h *APIHandler) RevokeAPIKey(w http.ResponseWriter, r *http.Request) {
	wsID, actorID := principalIdentity(r)
	if wsID == uuid.Nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
		return
	}

	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		http.Error(w, `{"error":"invalid api key id"}`, http.StatusBadRequest)
		return
	}

	if err := h.authService.RevokeAPIKey(r.Context(), wsID, id, actorID); err != nil {
		w.Header().Set("Content-Type", "application/json")
		if errors.Is(err, domain.ErrNotFound) {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "api key not found"})
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// DELETE /api/v1/policies/{id}
func (h *APIHandler) DeletePolicy(w http.ResponseWriter, r *http.Request) {
	wsID, actorID := principalIdentity(r)
	if wsID == uuid.Nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
		return
	}

	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		http.Error(w, `{"error":"invalid policy id"}`, http.StatusBadRequest)
		return
	}

	if err := h.policyService.DeletePolicy(r.Context(), wsID, id, actorID); err != nil {
		w.Header().Set("Content-Type", "application/json")
		if errors.Is(err, domain.ErrNotFound) {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "policy not found"})
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// GET /api/v1/webhooks
func (h *APIHandler) ListWebhooks(w http.ResponseWriter, r *http.Request) {
	wsID, _ := principalIdentity(r)
	if wsID == uuid.Nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
		return
	}

	hooks, err := h.webhookDispatcher.ListWebhooks(r.Context(), wsID)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	if hooks == nil {
		hooks = []domain.Webhook{}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"webhooks": hooks})
}

// DELETE /api/v1/webhooks/{id}
func (h *APIHandler) DeleteWebhook(w http.ResponseWriter, r *http.Request) {
	wsID, _ := principalIdentity(r)
	if wsID == uuid.Nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "unauthorized"})
		return
	}

	id, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		http.Error(w, `{"error":"invalid webhook id"}`, http.StatusBadRequest)
		return
	}

	if err := h.webhookDispatcher.DeleteWebhook(r.Context(), wsID, id); err != nil {
		w.Header().Set("Content-Type", "application/json")
		if errors.Is(err, domain.ErrNotFound) {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "webhook not found"})
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	w.WriteHeader(http.StatusNoContent)
}
