package services

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/relay/relay/internal/core/domain"
	"github.com/relay/relay/internal/core/ports"
	"golang.org/x/crypto/bcrypt"
)

type RegisterRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	Name     string `json:"name"`
}

type LoginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type SessionService struct {
	repo                     ports.Repository
	mailer                   ports.Mailer
	baseURL                  string
	requireEmailVerification bool
}

var (
	dummyBcryptHash, _ = bcrypt.GenerateFromPassword([]byte("timing-mitigation-dummy-password"), bcrypt.DefaultCost)
)

func NewSessionService(repo ports.Repository) *SessionService {
	return &SessionService{repo: repo}
}

func (s *SessionService) SetMailer(m ports.Mailer, baseURL string) {
	s.mailer = m
	s.baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
}

func (s *SessionService) SetRequireEmailVerification(required bool) {
	s.requireEmailVerification = required
}

func (s *SessionService) RequireEmailVerification() bool {
	return s.requireEmailVerification
}

func (s *SessionService) sendVerificationForUser(ctx context.Context, user *domain.User) error {
	rawToken, err := domain.GenerateSecureToken(32)
	if err != nil {
		return fmt.Errorf("verification token entropy: %w", err)
	}
	now := time.Now().UTC()
	tok := &domain.EmailVerificationToken{
		ID:        uuid.New(),
		UserID:    user.ID,
		TokenHash: domain.HashToken(rawToken),
		ExpiresAt: now.Add(24 * time.Hour),
		CreatedAt: now,
	}
	if err := s.repo.CreateEmailVerificationToken(ctx, tok); err != nil {
		return fmt.Errorf("store verification token: %w", err)
	}
	if s.mailer != nil {
		base := s.baseURL
		if base == "" {
			base = "http://localhost:8080"
		}
		verifyURL := fmt.Sprintf("%s/api/v1/auth/verify-email?token=%s", base, url.QueryEscape(rawToken))
		if err := s.mailer.SendVerificationEmail(ctx, user.Email, user.Name, verifyURL); err != nil {
			slog.Error("failed to dispatch verification email", "user_id", user.ID, "err", err)
		}
	}
	return nil
}

func (s *SessionService) Register(ctx context.Context, req RegisterRequest, ip, userAgent string) (*domain.User, *domain.Session, string, error) {
	email := strings.TrimSpace(strings.ToLower(req.Email))
	if _, err := mail.ParseAddress(email); err != nil {
		return nil, nil, "", fmt.Errorf("%w: invalid email address", domain.ErrValidation)
	}

	if len(req.Password) < 8 {
		return nil, nil, "", fmt.Errorf("%w: password must be at least 8 characters", domain.ErrValidation)
	}
	if len(req.Password) > 72 {
		return nil, nil, "", fmt.Errorf("%w: password cannot exceed 72 characters", domain.ErrValidation)
	}

	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = strings.Split(email, "@")[0]
	}

	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		return nil, nil, "", fmt.Errorf("hash password: %w", err)
	}

	now := time.Now().UTC()
	user := &domain.User{
		ID:        uuid.New(),
		Email:     email,
		Name:      name,
		Status:    "active",
		CreatedAt: now,
		UpdatedAt: now,
	}

	if err := s.repo.CreateUser(ctx, user, string(hashedPassword)); err != nil {
		if errors.Is(err, domain.ErrAlreadyExists) {
			return nil, nil, "", domain.ErrRegistrationFailed
		}
		return nil, nil, "", err
	}

	_ = s.sendVerificationForUser(ctx, user)

	if s.requireEmailVerification {
		return user, nil, "", nil
	}

	sess, rawToken, _, err := s.Login(ctx, email, req.Password, ip, userAgent)
	if err != nil {
		return user, nil, "", nil
	}

	return user, sess, rawToken, nil
}

func (s *SessionService) Login(ctx context.Context, email, password, ip, userAgent string) (*domain.Session, string, *domain.User, error) {
	email = strings.TrimSpace(strings.ToLower(email))
	user, passwordHash, err := s.repo.GetUserByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			// Perform dummy bcrypt comparison to ensure constant time and prevent email enumeration
			_ = bcrypt.CompareHashAndPassword(dummyBcryptHash, []byte(password))
			return nil, "", nil, domain.ErrInvalidPassword
		}
		return nil, "", nil, err
	}

	if err := bcrypt.CompareHashAndPassword([]byte(passwordHash), []byte(password)); err != nil {
		return nil, "", nil, domain.ErrInvalidPassword
	}

	if s.requireEmailVerification && !user.EmailVerified {
		return nil, "", nil, domain.ErrEmailNotVerified
	}

	return s.issueSessionForUser(ctx, user, ip, userAgent)
}

func (s *SessionService) VerifyEmail(ctx context.Context, rawToken string) (*domain.User, error) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return nil, domain.ErrInvalidVerificationToken
	}
	return s.repo.ConsumeEmailVerificationToken(ctx, domain.HashToken(rawToken), time.Now().UTC())
}

// ResendVerificationEmail issues a fresh verification token for an unverified user.
// Returns nil when the email does not exist or is already verified to prevent account enumeration.
func (s *SessionService) ResendVerificationEmail(ctx context.Context, email string) error {
	email = strings.TrimSpace(strings.ToLower(email))
	if _, err := mail.ParseAddress(email); err != nil {
		return fmt.Errorf("%w: invalid email address", domain.ErrValidation)
	}
	user, _, err := s.repo.GetUserByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil
		}
		return err
	}
	if user.EmailVerified {
		return nil
	}
	return s.sendVerificationForUser(ctx, user)
}

// IssueSessionForOIDC looks up an existing linked OIDC identity or provisions a new isolated SSO user.
// Unlinked local accounts with the same email are rejected with ErrOIDCEmailCollision to prevent pre-hijacking.
func (s *SessionService) IssueSessionForOIDC(ctx context.Context, issuer, subject, email, name, ip, userAgent string) (*domain.Session, string, *domain.User, error) {
	issuer = strings.TrimSpace(issuer)
	subject = strings.TrimSpace(subject)
	if issuer == "" || subject == "" {
		return nil, "", nil, fmt.Errorf("%w: missing oidc issuer or subject", domain.ErrValidation)
	}

	email = strings.TrimSpace(strings.ToLower(email))
	if _, err := mail.ParseAddress(email); err != nil {
		return nil, "", nil, fmt.Errorf("%w: invalid oidc email", domain.ErrValidation)
	}

	user, err := s.repo.GetUserByOIDCIdentity(ctx, issuer, subject)
	if err != nil {
		if !errors.Is(err, domain.ErrNotFound) {
			return nil, "", nil, err
		}

		// Provision new SSO user bound to (issuer, subject) with an unusable random password hash
		if strings.TrimSpace(name) == "" {
			name = strings.Split(email, "@")[0]
		}
		randomSecret, err := domain.GenerateSecureToken(32)
		if err != nil {
			return nil, "", nil, fmt.Errorf("sso credential entropy: %w", err)
		}
		hashed, err := bcrypt.GenerateFromPassword([]byte(randomSecret), bcrypt.DefaultCost)
		if err != nil {
			return nil, "", nil, fmt.Errorf("hash sso credential: %w", err)
		}

		now := time.Now().UTC()
		user = &domain.User{
			ID:              uuid.New(),
			Email:           email,
			Name:            strings.TrimSpace(name),
			Status:          "active",
			EmailVerified:   true,
			EmailVerifiedAt: &now,
			CreatedAt:       now,
			UpdatedAt:       now,
		}
		if err := s.repo.CreateOIDCUser(ctx, user, string(hashed), issuer, subject); err != nil {
			if errors.Is(err, domain.ErrAlreadyExists) {
				return nil, "", nil, domain.ErrOIDCEmailCollision
			}
			return nil, "", nil, fmt.Errorf("provision oidc user: %w", err)
		}
	}

	return s.issueSessionForUser(ctx, user, ip, userAgent)
}

func (s *SessionService) issueSessionForUser(ctx context.Context, user *domain.User, ip, userAgent string) (*domain.Session, string, *domain.User, error) {
	wsID, role, err := s.repo.GetUserPrimaryWorkspace(ctx, user.ID)
	if err != nil {
		return nil, "", nil, fmt.Errorf("workspace membership resolution: %w", err)
	}

	rawToken, err := domain.GenerateSecureToken(32)
	if err != nil {
		return nil, "", nil, fmt.Errorf("session token entropy: %w", err)
	}

	csrfToken, err := domain.GenerateSecureToken(32)
	if err != nil {
		return nil, "", nil, fmt.Errorf("csrf token entropy: %w", err)
	}

	sessionHash := domain.HashToken(rawToken)
	now := time.Now().UTC()

	session := &domain.Session{
		ID:          uuid.New(),
		UserID:      user.ID,
		WorkspaceID: wsID,
		Role:        role,
		SessionHash: sessionHash,
		CSRFToken:   csrfToken,
		IP:          ip,
		UserAgent:   userAgent,
		ExpiresAt:   now.Add(7 * 24 * time.Hour), // 7-day session validity
		CreatedAt:   now,
	}

	if err := s.repo.CreateSession(ctx, session); err != nil {
		return nil, "", nil, fmt.Errorf("persist session: %w", err)
	}

	return session, rawToken, user, nil
}

func (s *SessionService) ValidateSession(ctx context.Context, rawToken string) (*domain.Session, *domain.User, error) {
	rawToken = strings.TrimSpace(rawToken)
	if rawToken == "" {
		return nil, nil, domain.ErrInvalidSession
	}

	sessionHash := domain.HashToken(rawToken)
	sess, user, err := s.repo.GetSessionByHash(ctx, sessionHash)
	if err != nil {
		return nil, nil, domain.ErrInvalidSession
	}

	if sess.IsExpired(time.Now().UTC()) {
		_ = s.repo.DeleteSession(ctx, sess.ID)
		return nil, nil, domain.ErrInvalidSession
	}

	return sess, user, nil
}

func (s *SessionService) Logout(ctx context.Context, sessionID uuid.UUID) error {
	return s.repo.DeleteSession(ctx, sessionID)
}
