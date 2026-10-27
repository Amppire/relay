package middleware

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/relay/relay/internal/core/domain"
	"github.com/relay/relay/internal/core/services"
)

const (
	SessionContextKey contextKey = "relay_session"
	UserContextKey    contextKey = "relay_user"
	SessionCookieName            = "relay_session"
)

type SessionMiddleware struct {
	sessionService *services.SessionService
}

func NewSessionMiddleware(sessionService *services.SessionService) *SessionMiddleware {
	return &SessionMiddleware{sessionService: sessionService}
}

// SetSessionCookie writes the secure session cookie to the response.
func SetSessionCookie(w http.ResponseWriter, r *http.Request, token string, expiresAt time.Time) {
	isSecure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    token,
		Path:     "/",
		Expires:  expiresAt,
		HttpOnly: true,
		Secure:   isSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

// ClearSessionCookie deletes the session cookie from the client.
func ClearSessionCookie(w http.ResponseWriter, r *http.Request) {
	isSecure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Expires:  time.Unix(0, 0),
		HttpOnly: true,
		Secure:   isSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

// LoadSession inspects the request for a session cookie and sets session/user in context.
func (m *SessionMiddleware) LoadSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie(SessionCookieName)
		if err == nil && cookie.Value != "" {
			sess, user, err := m.sessionService.ValidateSession(r.Context(), cookie.Value)
			if err == nil {
				ctx := context.WithValue(r.Context(), SessionContextKey, sess)
				ctx = context.WithValue(ctx, UserContextKey, user)
				r = r.WithContext(ctx)
			}
		}
		next.ServeHTTP(w, r)
	})
}

// RequireSession blocks requests that do not have an active session.
func (m *SessionMiddleware) RequireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sess := GetSessionFromContext(r.Context())
		if sess == nil {
			http.Error(w, `{"error":"unauthorized: session required"}`, http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// CSRFProtection enforces X-CSRF-Token validation for state-changing requests when a session is active.
// Requests authenticated with Bearer API tokens or requests without session cookies bypass this check.
func (m *SessionMiddleware) CSRFProtection(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			// If request is authenticated via a verified API Key, CSRF does not apply (no ambient credentials)
			if apiKey := GetAPIKeyFromContext(r.Context()); apiKey != nil {
				next.ServeHTTP(w, r)
				return
			}

			sess := GetSessionFromContext(r.Context())
			if sess != nil {
				csrfToken := r.Header.Get("X-CSRF-Token")
				if !sess.ValidateCSRF(csrfToken) {
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusForbidden)
					_, _ = w.Write([]byte(`{"error":"invalid or missing CSRF token"}`))
					return
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

func GetSessionFromContext(ctx context.Context) *domain.Session {
	if val, ok := ctx.Value(SessionContextKey).(*domain.Session); ok {
		return val
	}
	return nil
}

func GetUserFromContext(ctx context.Context) *domain.User {
	if val, ok := ctx.Value(UserContextKey).(*domain.User); ok {
		return val
	}
	return nil
}
