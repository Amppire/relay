package handlers

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/relay/relay/internal/core/domain"
	"github.com/relay/relay/internal/core/services"
	"github.com/relay/relay/internal/http/middleware"
)

const oidcStateCookieName = "relay_oidc_state"

// GET /api/v1/auth/oidc/providers
func (h *APIHandler) ListOIDCProviders(w http.ResponseWriter, r *http.Request) {
	var providers []string
	if h.oidcService != nil {
		providers = h.oidcService.ListProviders()
	}
	if providers == nil {
		providers = []string{}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"providers": providers})
}

// GET /api/v1/auth/oidc/{provider}/login
func (h *APIHandler) OIDCLogin(w http.ResponseWriter, r *http.Request) {
	if h.oidcService == nil {
		http.Error(w, `{"error":"oidc not configured"}`, http.StatusNotFound)
		return
	}

	provider := chi.URLParam(r, "provider")
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	redirectURI := fmt.Sprintf("%s://%s/api/v1/auth/oidc/%s/callback", scheme, r.Host, provider)

	authURL, state, err := h.oidcService.BeginAuth(r.Context(), provider, redirectURI)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		if errors.Is(err, services.ErrOIDCProviderNotFound) {
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "oidc provider not found"})
			return
		}
		w.WriteHeader(http.StatusBadGateway)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "failed to initiate oidc login"})
		return
	}

	isSecure := scheme == "https"
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookieName,
		Value:    state,
		Path:     "/api/v1/auth/oidc",
		MaxAge:   600,
		Expires:  time.Now().UTC().Add(10 * time.Minute),
		HttpOnly: true,
		Secure:   isSecure,
		SameSite: http.SameSiteLaxMode,
	})

	http.Redirect(w, r, authURL, http.StatusFound)
}

// GET /api/v1/auth/oidc/{provider}/callback
func (h *APIHandler) OIDCCallback(w http.ResponseWriter, r *http.Request) {
	if h.oidcService == nil {
		http.Error(w, `{"error":"oidc not configured"}`, http.StatusNotFound)
		return
	}

	provider := chi.URLParam(r, "provider")
	state := r.URL.Query().Get("state")
	code := r.URL.Query().Get("code")

	stateCookie, err := r.Cookie(oidcStateCookieName)
	if err != nil || state == "" || subtle.ConstantTimeCompare([]byte(stateCookie.Value), []byte(state)) != 1 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid or missing oidc state"})
		return
	}

	// Clear one-time state cookie
	isSecure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookieName,
		Value:    "",
		Path:     "/api/v1/auth/oidc",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
		HttpOnly: true,
		Secure:   isSecure,
		SameSite: http.SameSiteLaxMode,
	})

	userInfo, err := h.oidcService.ExchangeAndFetchUser(r.Context(), provider, state, code)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		if errors.Is(err, services.ErrOIDCInvalidState) {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		slog.Error("oidc callback failed", "provider", provider, "err", err)
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "oidc authentication failed"})
		return
	}

	sess, rawToken, user, err := h.sessionService.IssueSessionForOIDC(r.Context(), userInfo.Issuer, userInfo.Sub, userInfo.Email, userInfo.Name, r.RemoteAddr, r.UserAgent())
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		if errors.Is(err, domain.ErrOIDCEmailCollision) {
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "an unlinked local account with this email already exists"})
			return
		}
		slog.Error("oidc session issuance failed", "err", err)
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "failed to create session"})
		return
	}

	middleware.SetSessionCookie(w, r, rawToken, sess.ExpiresAt)

	if redirectTo := h.oidcService.PostLoginRedirectURL(); redirectTo != "" {
		http.Redirect(w, r, redirectTo, http.StatusFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"user":       user,
		"csrf_token": sess.CSRFToken,
	})
}
