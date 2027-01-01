package domain

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"time"

	"github.com/google/uuid"
)

var (
	ErrInvalidSession           = errors.New("invalid or expired session")
	ErrInvalidPassword          = errors.New("invalid email or password")
	ErrCSRFMismatch             = errors.New("invalid or missing CSRF token")
	ErrValidation               = errors.New("validation error")
	ErrRegistrationFailed       = errors.New("registration failed")
	ErrOIDCEmailCollision       = errors.New("an unlinked local account with this email already exists")
	ErrEmailNotVerified         = errors.New("email address not verified")
	ErrInvalidVerificationToken = errors.New("invalid or expired verification token")
)

type Session struct {
	ID          uuid.UUID `json:"id"`
	UserID      uuid.UUID `json:"user_id"`
	WorkspaceID uuid.UUID `json:"workspace_id"`
	Role        Role      `json:"role,omitempty"`
	SessionHash string    `json:"-"`
	CSRFToken   string    `json:"csrf_token"`
	IP          string    `json:"ip,omitempty"`
	UserAgent   string    `json:"user_agent,omitempty"`
	ExpiresAt   time.Time `json:"expires_at"`
	CreatedAt   time.Time `json:"created_at"`
}

func (s *Session) IsExpired(now time.Time) bool {
	return !s.ExpiresAt.After(now)
}

func (s *Session) ValidateCSRF(submittedToken string) bool {
	if submittedToken == "" || s.CSRFToken == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(submittedToken), []byte(s.CSRFToken)) == 1
}

func GenerateSecureToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
