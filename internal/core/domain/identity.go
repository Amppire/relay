package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
)

var (
	ErrInvalidAPIKey     = errors.New("invalid or revoked API key")
	ErrInsufficientScope = errors.New("insufficient API key scope")
	ErrLastOwner         = errors.New("cannot remove or demote the last workspace owner")
	ErrDefaultDomain     = errors.New("cannot delete the default workspace domain")
)

type Role string

const (
	RoleOwner   Role = "owner"
	RoleAdmin   Role = "admin"
	RoleEditor  Role = "editor"
	RoleViewer  Role = "viewer"
	RoleAuditor Role = "auditor"
)

// RoleHasScope checks whether a workspace member role permits the requested scope.
func RoleHasScope(role Role, requiredScope string) bool {
	switch role {
	case RoleOwner, RoleAdmin:
		return true
	case RoleEditor:
		switch requiredScope {
		case "link:read", "link:write", "link:create",
			"paste:read", "paste:write",
			"secret:read", "secret:write",
			"file:read", "file:write",
			"request:read", "request:write",
			"policy:read", "policy:write",
			"webhook:read", "webhook:write":
			return true
		}
		return false
	case RoleViewer:
		return strings.HasSuffix(requiredScope, ":read") && requiredScope != "audit:read"
	case RoleAuditor:
		return requiredScope == "audit:read" || requiredScope == "policy:read" || requiredScope == "link:read"
	default:
		return false
	}
}

type User struct {
	ID              uuid.UUID  `json:"id"`
	Email           string     `json:"email"`
	Name            string     `json:"name"`
	Status          string     `json:"status"`
	EmailVerified   bool       `json:"email_verified"`
	EmailVerifiedAt *time.Time `json:"email_verified_at,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

type EmailVerificationToken struct {
	ID        uuid.UUID  `json:"id"`
	UserID    uuid.UUID  `json:"user_id"`
	TokenHash string     `json:"-"`
	ExpiresAt time.Time  `json:"expires_at"`
	UsedAt    *time.Time `json:"used_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
}

type WorkspaceMember struct {
	ID          uuid.UUID `json:"id"`
	WorkspaceID uuid.UUID `json:"workspace_id"`
	UserID      uuid.UUID `json:"user_id"`
	Role        Role      `json:"role"`
	CreatedAt   time.Time `json:"created_at"`
}

type WorkspaceMemberDetail struct {
	ID          uuid.UUID `json:"id"`
	WorkspaceID uuid.UUID `json:"workspace_id"`
	UserID      uuid.UUID `json:"user_id"`
	Email       string    `json:"email"`
	Name        string    `json:"name"`
	Role        Role      `json:"role"`
	CreatedAt   time.Time `json:"created_at"`
}

func IsValidRole(role Role) bool {
	switch role {
	case RoleOwner, RoleAdmin, RoleEditor, RoleViewer, RoleAuditor:
		return true
	default:
		return false
	}
}

type APIKey struct {
	ID          uuid.UUID  `json:"id"`
	WorkspaceID uuid.UUID  `json:"workspace_id"`
	Name        string     `json:"name"`
	KeyPrefix   string     `json:"key_prefix"`
	KeyHash     string     `json:"-"`
	Scopes      []string   `json:"scopes"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
}

func HashToken(rawToken string) string {
	digest := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(digest[:])
}

func (k *APIKey) HasScope(requiredScope string) bool {
	for _, s := range k.Scopes {
		if s == "*" || s == requiredScope {
			return true
		}
		// e.g. "link:*" matches "link:create"
		if strings.HasSuffix(s, ":*") && strings.HasPrefix(requiredScope, strings.TrimSuffix(s, "*")) {
			return true
		}
	}
	return false
}

// IsValidScope checks that an individual scope string does not contain separators or whitespace.
func IsValidScope(scope string) bool {
	if scope == "" {
		return false
	}
	return !strings.ContainsAny(scope, ", \t\r\n")
}

// CoversScope reports whether this key's authority is a superset of requestedScope,
// preventing a child key from escalating beyond its parent key's permissions.
func (k *APIKey) CoversScope(requestedScope string) bool {
	if !IsValidScope(requestedScope) {
		return false
	}
	for _, s := range k.Scopes {
		if s == "*" {
			return true
		}
	}
	if requestedScope == "*" {
		return false
	}
	if strings.HasSuffix(requestedScope, ":*") {
		for _, s := range k.Scopes {
			if s == requestedScope {
				return true
			}
		}
		return false
	}
	return k.HasScope(requestedScope)
}

func (k *APIKey) IsActive(now time.Time) bool {
	if k.RevokedAt != nil && !k.RevokedAt.After(now) {
		return false
	}
	if k.ExpiresAt != nil && !k.ExpiresAt.After(now) {
		return false
	}
	return true
}

type AuditEvent struct {
	ID          uuid.UUID         `json:"id"`
	WorkspaceID uuid.UUID         `json:"workspace_id"`
	ActorID     *uuid.UUID        `json:"actor_id,omitempty"`
	ActorType   string            `json:"actor_type"` // "user", "api_key", "system"
	ActorName   string            `json:"actor_name,omitempty"`
	ActorEmail  string            `json:"actor_email,omitempty"`
	Action      string            `json:"action"`     // "link.create", "paste.create", etc.
	ResourceID  *uuid.UUID        `json:"resource_id,omitempty"`
	IP          string            `json:"ip,omitempty"`
	UserAgent   string            `json:"user_agent,omitempty"`
	Metadata    map[string]any    `json:"metadata,omitempty"`
	CreatedAt   time.Time         `json:"created_at"`
}
