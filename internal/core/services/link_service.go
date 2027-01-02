package services

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/relay/relay/internal/core/domain"
	"github.com/relay/relay/internal/core/ports"
	"github.com/relay/relay/internal/platform/security"
	"github.com/relay/relay/internal/platform/telemetry"
)

type CreateLinkRequest struct {
	WorkspaceID    uuid.UUID  `json:"-"`
	DestinationURL string     `json:"destination_url"`
	Slug           string     `json:"slug,omitempty"`
	Hostname       string     `json:"hostname,omitempty"`
	RedirectCode   int        `json:"redirect_code,omitempty"`
	PolicyID       *uuid.UUID `json:"policy_id,omitempty"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	MaxAccesses    *int64     `json:"max_accesses,omitempty"`
	FallbackURL    *string    `json:"fallback_url,omitempty"`
	PreserveQuery  bool       `json:"preserve_query"`
}

type CreateLinkResponse struct {
	LinkID         uuid.UUID  `json:"link_id"`
	ResourceID     uuid.UUID  `json:"resource_id"`
	Slug           string     `json:"slug"`
	URL            string     `json:"url"`
	DestinationURL string     `json:"destination_url"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
}

type LinkService struct {
	repo            ports.Repository
	policyService   *PolicyService
	cache           ports.Cache
	analyticsBuffer ports.AnalyticsBuffer
	defaultBaseURL  string
}

func NewLinkService(repo ports.Repository, policyService *PolicyService, cache ports.Cache, analytics ports.AnalyticsBuffer, defaultBaseURL string) *LinkService {
	return &LinkService{
		repo:            repo,
		policyService:   policyService,
		cache:           cache,
		analyticsBuffer: analytics,
		defaultBaseURL:  strings.TrimRight(defaultBaseURL, "/"),
	}
}

func (s *LinkService) CreateRedirect(ctx context.Context, req CreateLinkRequest) (*CreateLinkResponse, error) {
	if req.DestinationURL == "" {
		return nil, fmt.Errorf("%w: destination_url cannot be empty", security.ErrInvalidDestinationURL)
	}

	if err := security.ValidateDestinationURL(ctx, req.DestinationURL); err != nil {
		return nil, fmt.Errorf("invalid destination: %w", err)
	}

	ws, defaultDomain, err := s.repo.GetOrCreateDefaultWorkspace(ctx)
	if err != nil {
		return nil, fmt.Errorf("resolve workspace: %w", err)
	}

	workspaceID := ws.ID
	if req.WorkspaceID != uuid.Nil {
		workspaceID = req.WorkspaceID
	}

	domainID := defaultDomain.ID
	domainHost := defaultDomain.Hostname

	if req.Hostname != "" && req.Hostname != domainHost {
		d, err := s.repo.GetDomainByHostname(ctx, req.Hostname)
		if err != nil {
			return nil, fmt.Errorf("invalid hostname: %w", err)
		}
		domainID = d.ID
		domainHost = d.Hostname
	}

	slug := strings.TrimSpace(req.Slug)
	if slug == "" {
		slug = generateRandomSlug(6)
	}

	redirCode := req.RedirectCode
	if redirCode == 0 {
		redirCode = 302
	}

	now := time.Now().UTC()
	resourceID := uuid.New()
	linkID := uuid.New()

	res := &domain.Resource{
		ID:          resourceID,
		WorkspaceID: workspaceID,
		PolicyID:    req.PolicyID,
		Type:        domain.ResourceTypeRedirect,
		Status:      domain.StatusActive,
		CreatedAt:   now,
		UpdatedAt:   now,
		ExpiresAt:   req.ExpiresAt,
		MaxAccesses: req.MaxAccesses,
		AccessCount: 0,
	}

	link := &domain.ResourceLink{
		ID:         linkID,
		ResourceID: resourceID,
		DomainID:   domainID,
		Slug:       slug,
		Enabled:    true,
		CreatedAt:  now,
	}

	redir := &domain.RedirectResource{
		ResourceID:    resourceID,
		DestinationURL: req.DestinationURL,
		RedirectCode:  redirCode,
		PreserveQuery: req.PreserveQuery,
		FallbackURL:   req.FallbackURL,
	}

	cacheKey := fmt.Sprintf("%s:%s", domainID.String(), slug)
	var preCreateGen uint64
	if s.cache != nil {
		preCreateGen = s.cache.Generation(ctx, cacheKey)
	}

	if err := s.repo.CreateRedirectLink(ctx, res, link, redir); err != nil {
		return nil, err
	}

	// Warm cache only if no concurrent invalidation occurred since before insert
	if s.cache != nil {
		s.cache.SetIfGeneration(ctx, cacheKey, &ports.ResolvedRedirect{
			Resource: res,
			Link:     link,
			Redirect: redir,
		}, preCreateGen)
	}

	fullURL := fmt.Sprintf("%s/%s", s.defaultBaseURL, slug)

	return &CreateLinkResponse{
		LinkID:         linkID,
		ResourceID:     resourceID,
		Slug:           slug,
		URL:            fullURL,
		DestinationURL: req.DestinationURL,
		ExpiresAt:      req.ExpiresAt,
		CreatedAt:      now,
	}, nil
}

func (s *LinkService) ResolveAndTrack(ctx context.Context, hostname, slug string, clientIP, userAgent, referer, queryParams string) (string, int, error) {
	d, err := s.repo.GetDomainByHostname(ctx, hostname)
	if err != nil {
		_, def, defErr := s.repo.GetOrCreateDefaultWorkspace(ctx)
		if defErr != nil {
			return "", 0, domain.ErrNotFound
		}
		d = def
	}

	cacheKey := fmt.Sprintf("%s:%s", d.ID.String(), slug)
	var resolved *ports.ResolvedRedirect
	var hit bool

	if s.cache != nil {
		resolved, hit = s.cache.Get(ctx, cacheKey)
	}

	if !hit {
		var preLookupGen uint64
		if s.cache != nil {
			preLookupGen = s.cache.Generation(ctx, cacheKey)
		}
		resolved, err = s.repo.ResolveLink(ctx, d.ID, slug)
		if err != nil {
			return "", 0, err
		}
		if s.cache != nil {
			s.cache.SetIfGeneration(ctx, cacheKey, resolved, preLookupGen)
		}
	}

	now := time.Now().UTC()
	if err := resolved.Resource.IsAccessible(now); err != nil {
		if resolved.Redirect.FallbackURL != nil {
			telemetry.DefaultMetrics.IncRedirects()
			return *resolved.Redirect.FallbackURL, 302, nil
		}
		return "", 0, err
	}

	// Policy enforcement (refresh persisted access count when a policy is bound)
	if s.policyService != nil && resolved.Resource.PolicyID != nil {
		currentCount := resolved.Resource.AccessCount
		if freshRes, fetchErr := s.repo.GetResourceByID(ctx, resolved.Resource.ID); fetchErr == nil {
			currentCount = freshRes.AccessCount
		}
		evalCtx := domain.EvaluationContext{
			ClientIP:    clientIP,
			CurrentTime: now,
			AccessCount: currentCount,
		}
		allowed, _, err := s.policyService.EvaluateAccess(ctx, resolved.Resource, evalCtx)
		if !allowed || err != nil {
			if resolved.Redirect.FallbackURL != nil {
				telemetry.DefaultMetrics.IncRedirects()
				return *resolved.Redirect.FallbackURL, 302, nil
			}
			return "", 0, domain.ErrPolicyDenied
		}
	}

	// Atomically enforce max_accesses and increment access count in the database
	if _, err := s.repo.ConsumeResourceAccess(ctx, resolved.Resource.ID); err != nil {
		if resolved.Redirect.FallbackURL != nil && (err == domain.ErrMaxAccessCount || err == domain.ErrRevoked) {
			telemetry.DefaultMetrics.IncRedirects()
			return *resolved.Redirect.FallbackURL, 302, nil
		}
		return "", 0, err
	}
	telemetry.DefaultMetrics.IncRedirects()

	// Async analytics
	if s.analyticsBuffer != nil {
		s.analyticsBuffer.Enqueue(domain.AnalyticsEvent{
			ID:         uuid.New(),
			LinkID:     resolved.Link.ID,
			ResourceID: resolved.Resource.ID,
			Timestamp:  now,
			IP:         anonymizeIP(clientIP),
			UserAgent:  userAgent,
			Referer:    referer,
		})
	}

	dest := resolved.Redirect.DestinationURL
	if resolved.Redirect.PreserveQuery && queryParams != "" {
		if strings.Contains(dest, "?") {
			dest = dest + "&" + queryParams
		} else {
			dest = dest + "?" + queryParams
		}
	}

	return dest, resolved.Redirect.RedirectCode, nil
}

func (s *LinkService) formatLinkURL(item *domain.LinkItem) string {
	base := s.defaultBaseURL
	if item.Hostname != "" && item.Hostname != "localhost" {
		base = "https://" + item.Hostname
	}
	switch domain.ResourceType(item.Type) {
	case domain.ResourceTypePaste:
		return fmt.Sprintf("%s/p/%s", base, item.Slug)
	case domain.ResourceTypeFile:
		return fmt.Sprintf("%s/f/%s", base, item.Slug)
	case domain.ResourceTypeSecret:
		return fmt.Sprintf("%s/s/%s", base, item.Slug)
	case domain.ResourceTypeRequest:
		return fmt.Sprintf("%s/r/%s", base, item.Slug)
	default:
		return fmt.Sprintf("%s/%s", base, item.Slug)
	}
}

func (s *LinkService) ListLinks(ctx context.Context, workspaceID uuid.UUID) ([]domain.LinkItem, error) {
	items, err := s.repo.ListLinks(ctx, workspaceID)
	if err != nil {
		return nil, err
	}
	for i := range items {
		items[i].URL = s.formatLinkURL(&items[i])
	}
	return items, nil
}

func (s *LinkService) GetLink(ctx context.Context, workspaceID, linkID uuid.UUID) (*domain.LinkItem, error) {
	item, err := s.repo.GetLinkByID(ctx, workspaceID, linkID)
	if err != nil {
		return nil, err
	}
	item.URL = s.formatLinkURL(item)
	return item, nil
}

type UpdateLinkRequest struct {
	DestinationURL *string    `json:"destination_url,omitempty"`
	Enabled        *bool      `json:"enabled,omitempty"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	ClearExpiresAt bool       `json:"clear_expires_at,omitempty"`
	MaxAccesses    *int64     `json:"max_accesses,omitempty"`
	ClearMaxAccess bool       `json:"clear_max_accesses,omitempty"`
}

func (s *LinkService) UpdateLink(ctx context.Context, workspaceID, linkID uuid.UUID, req UpdateLinkRequest) (*domain.LinkItem, error) {
	if req.DestinationURL != nil {
		dest := strings.TrimSpace(*req.DestinationURL)
		if dest == "" {
			return nil, fmt.Errorf("%w: destination_url cannot be empty", security.ErrInvalidDestinationURL)
		}
		if err := security.ValidateDestinationURL(ctx, dest); err != nil {
			return nil, fmt.Errorf("invalid destination: %w", err)
		}
		req.DestinationURL = &dest
	}

	patch := domain.LinkPatch{
		DestinationURL: req.DestinationURL,
		Enabled:        req.Enabled,
		ExpiresAt:      req.ExpiresAt,
		ClearExpiresAt: req.ClearExpiresAt,
		MaxAccesses:    req.MaxAccesses,
		ClearMaxAccess: req.ClearMaxAccess,
	}

	domainID, slug, err := s.repo.UpdateLink(ctx, workspaceID, linkID, patch)
	if err != nil {
		return nil, err
	}

	if s.cache != nil && domainID != uuid.Nil && slug != "" {
		cacheKey := fmt.Sprintf("%s:%s", domainID.String(), slug)
		s.cache.Delete(ctx, cacheKey)
	}

	return s.GetLink(ctx, workspaceID, linkID)
}

func (s *LinkService) GetLinkStats(ctx context.Context, workspaceID, linkID uuid.UUID, recentLimit int) (*domain.LinkStats, error) {
	if s.analyticsBuffer != nil {
		_ = s.analyticsBuffer.Flush(ctx)
	}
	return s.repo.GetLinkStats(ctx, workspaceID, linkID, recentLimit)
}

func (s *LinkService) DeleteLink(ctx context.Context, workspaceID, linkID uuid.UUID) error {
	domainID, slug, err := s.repo.DeleteLink(ctx, workspaceID, linkID)
	if err != nil {
		return err
	}
	if s.cache != nil && domainID != uuid.Nil && slug != "" {
		cacheKey := fmt.Sprintf("%s:%s", domainID.String(), slug)
		s.cache.Delete(ctx, cacheKey)
	}
	return nil
}

func generateRandomSlug(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)[:n]
}

func anonymizeIP(ip string) string {
	parts := strings.Split(ip, ".")
	if len(parts) == 4 {
		return fmt.Sprintf("%s.%s.%s.0", parts[0], parts[1], parts[2])
	}
	return "0.0.0.0"
}
