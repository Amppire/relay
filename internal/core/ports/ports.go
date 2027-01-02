package ports

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/relay/relay/internal/core/domain"
)

// ResolvedRedirect is returned by the redirect resolver.
type ResolvedRedirect struct {
	Resource *domain.Resource
	Link     *domain.ResourceLink
	Redirect *domain.RedirectResource
}

// ResolvedPaste is returned by the paste resolver.
type ResolvedPaste struct {
	Resource *domain.Resource
	Link     *domain.ResourceLink
	Paste    *domain.PasteResource
}

// ResolvedSecret is returned by the secret resolver.
type ResolvedSecret struct {
	Resource *domain.Resource
	Link     *domain.ResourceLink
	Secret   *domain.SecretResource
}

type Repository interface {
	// Workspace & Domain
	GetOrCreateDefaultWorkspace(ctx context.Context) (*domain.Workspace, *domain.Domain, error)
	GetDomainByHostname(ctx context.Context, hostname string) (*domain.Domain, error)
	ListDomains(ctx context.Context, workspaceID uuid.UUID) ([]domain.Domain, error)
	CreateDomain(ctx context.Context, d *domain.Domain) error
	DeleteDomain(ctx context.Context, workspaceID, id uuid.UUID) error

	// Workspace Members
	ListWorkspaceMembers(ctx context.Context, workspaceID uuid.UUID) ([]domain.WorkspaceMemberDetail, error)
	AddWorkspaceMemberByEmail(ctx context.Context, workspaceID uuid.UUID, email string, role domain.Role) (*domain.WorkspaceMemberDetail, error)
	UpdateWorkspaceMemberRole(ctx context.Context, workspaceID, memberID uuid.UUID, role domain.Role) error
	RemoveWorkspaceMember(ctx context.Context, workspaceID, memberID uuid.UUID) error

	// Resource & Links
	CreateRedirectLink(ctx context.Context, res *domain.Resource, link *domain.ResourceLink, redir *domain.RedirectResource) error
	CreatePasteLink(ctx context.Context, res *domain.Resource, link *domain.ResourceLink, paste *domain.PasteResource) error
	CreateSecretLink(ctx context.Context, res *domain.Resource, link *domain.ResourceLink, secret *domain.SecretResource) error
	ResolveLink(ctx context.Context, domainID uuid.UUID, slug string) (*ResolvedRedirect, error)
	ResolvePaste(ctx context.Context, domainID uuid.UUID, slug string) (*ResolvedPaste, error)
	ResolveSecret(ctx context.Context, domainID uuid.UUID, slug string) (*ResolvedSecret, error)
	ConsumeSecret(ctx context.Context, resourceID uuid.UUID) (*domain.SecretResource, error)
	GetResourceByID(ctx context.Context, id uuid.UUID) (*domain.Resource, error)
	IncrementAccessCount(ctx context.Context, resourceID uuid.UUID) error
	ConsumeResourceAccess(ctx context.Context, resourceID uuid.UUID) (int64, error)
	DeleteLink(ctx context.Context, workspaceID, id uuid.UUID) (uuid.UUID, string, error)
	GetLinkByID(ctx context.Context, workspaceID, id uuid.UUID) (*domain.LinkItem, error)
	UpdateLink(ctx context.Context, workspaceID, id uuid.UUID, patch domain.LinkPatch) (uuid.UUID, string, error)
	ListLinks(ctx context.Context, workspaceID uuid.UUID) ([]domain.LinkItem, error)

	// Users & Sessions
	CreateUser(ctx context.Context, user *domain.User, passwordHash string) error
	CreateOIDCUser(ctx context.Context, user *domain.User, passwordHash, issuer, subject string) error
	GetUserByEmail(ctx context.Context, email string) (*domain.User, string, error) // returns user and password_hash
	GetUserByOIDCIdentity(ctx context.Context, issuer, subject string) (*domain.User, error)
	GetUserPrimaryWorkspace(ctx context.Context, userID uuid.UUID) (uuid.UUID, domain.Role, error)
	CreateSession(ctx context.Context, session *domain.Session) error
	GetSessionByHash(ctx context.Context, sessionHash string) (*domain.Session, *domain.User, error)
	DeleteSession(ctx context.Context, sessionID uuid.UUID) error
	CreateEmailVerificationToken(ctx context.Context, token *domain.EmailVerificationToken) error
	ConsumeEmailVerificationToken(ctx context.Context, tokenHash string, now time.Time) (*domain.User, error)

	// Files
	CreateFileLink(ctx context.Context, res *domain.Resource, link *domain.ResourceLink, file *domain.FileResource) error
	ResolveFile(ctx context.Context, domainID uuid.UUID, slug string) (*domain.Resource, *domain.ResourceLink, *domain.FileResource, error)

	// Requests
	CreateRequestPortal(ctx context.Context, res *domain.Resource, link *domain.ResourceLink, req *domain.RequestResource) error
	ResolveRequest(ctx context.Context, domainID uuid.UUID, slug string) (*domain.Resource, *domain.ResourceLink, *domain.RequestResource, error)
	FulfillRequest(ctx context.Context, resourceID uuid.UUID, payload, encKey, nonce []byte) error

	// Webhooks
	CreateWebhook(ctx context.Context, webhook *domain.Webhook) error
	ListWebhooks(ctx context.Context, workspaceID uuid.UUID) ([]domain.Webhook, error)
	DeleteWebhook(ctx context.Context, workspaceID, id uuid.UUID) error

	// Policies
	CreatePolicy(ctx context.Context, policy *domain.Policy) error
	GetPolicyByID(ctx context.Context, id uuid.UUID) (*domain.Policy, error)
	ListPolicies(ctx context.Context, workspaceID uuid.UUID) ([]domain.Policy, error)
	DeletePolicy(ctx context.Context, workspaceID, id uuid.UUID) error

	// API Keys
	CreateAPIKey(ctx context.Context, key *domain.APIKey) error
	GetAPIKeyByHash(ctx context.Context, keyHash string) (*domain.APIKey, error)
	ListAPIKeys(ctx context.Context, workspaceID uuid.UUID) ([]domain.APIKey, error)
	RevokeAPIKey(ctx context.Context, workspaceID, id uuid.UUID) error

	// Audit Logs
	RecordAuditEvent(ctx context.Context, event *domain.AuditEvent) error
	ListAuditEvents(ctx context.Context, workspaceID uuid.UUID, limit int) ([]domain.AuditEvent, error)

	// Analytics
	RecordAnalyticsEvents(ctx context.Context, events []domain.AnalyticsEvent) error
	GetLinkStats(ctx context.Context, workspaceID, linkID uuid.UUID, recentLimit int) (*domain.LinkStats, error)
}

type Cache interface {
	Get(ctx context.Context, key string) (*ResolvedRedirect, bool)
	Generation(ctx context.Context, key string) uint64
	Set(ctx context.Context, key string, val *ResolvedRedirect)
	SetIfGeneration(ctx context.Context, key string, val *ResolvedRedirect, expectedGen uint64) bool
	Delete(ctx context.Context, key string)
	Clear(ctx context.Context)
}

type AnalyticsBuffer interface {
	Enqueue(event domain.AnalyticsEvent)
	Flush(ctx context.Context) error
	Close() error
}

type Mailer interface {
	SendVerificationEmail(ctx context.Context, toEmail, userName, verifyURL string) error
}
