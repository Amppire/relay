package services

import (
	"context"
	"fmt"
	"net/mail"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/relay/relay/internal/core/domain"
	"github.com/relay/relay/internal/core/ports"
)

var hostnamePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)

type WorkspaceService struct {
	repo ports.Repository
}

func NewWorkspaceService(repo ports.Repository) *WorkspaceService {
	return &WorkspaceService{repo: repo}
}

func (s *WorkspaceService) ListMembers(ctx context.Context, workspaceID uuid.UUID) ([]domain.WorkspaceMemberDetail, error) {
	return s.repo.ListWorkspaceMembers(ctx, workspaceID)
}

func (s *WorkspaceService) AddMember(ctx context.Context, workspaceID uuid.UUID, email string, role domain.Role, actorID *uuid.UUID) (*domain.WorkspaceMemberDetail, error) {
	email = strings.TrimSpace(strings.ToLower(email))
	if _, err := mail.ParseAddress(email); err != nil {
		return nil, fmt.Errorf("%w: invalid email address", domain.ErrValidation)
	}
	if !domain.IsValidRole(role) {
		return nil, fmt.Errorf("%w: invalid role", domain.ErrValidation)
	}

	member, err := s.repo.AddWorkspaceMemberByEmail(ctx, workspaceID, email, role)
	if err != nil {
		return nil, err
	}

	_ = s.repo.RecordAuditEvent(ctx, &domain.AuditEvent{
		ID:          uuid.New(),
		WorkspaceID: workspaceID,
		ActorID:     actorID,
		ActorType:   "user",
		Action:      "workspace.member_add",
		Metadata:    map[string]any{"email": email, "role": string(role)},
		CreatedAt:   time.Now().UTC(),
	})

	return member, nil
}

func (s *WorkspaceService) UpdateMemberRole(ctx context.Context, workspaceID, memberID uuid.UUID, role domain.Role, actorID *uuid.UUID) error {
	if !domain.IsValidRole(role) {
		return fmt.Errorf("%w: invalid role", domain.ErrValidation)
	}
	if err := s.repo.UpdateWorkspaceMemberRole(ctx, workspaceID, memberID, role); err != nil {
		return err
	}

	_ = s.repo.RecordAuditEvent(ctx, &domain.AuditEvent{
		ID:          uuid.New(),
		WorkspaceID: workspaceID,
		ActorID:     actorID,
		ActorType:   "user",
		Action:      "workspace.member_role_update",
		Metadata:    map[string]any{"member_id": memberID.String(), "role": string(role)},
		CreatedAt:   time.Now().UTC(),
	})
	return nil
}

func (s *WorkspaceService) RemoveMember(ctx context.Context, workspaceID, memberID uuid.UUID, actorID *uuid.UUID) error {
	if err := s.repo.RemoveWorkspaceMember(ctx, workspaceID, memberID); err != nil {
		return err
	}

	_ = s.repo.RecordAuditEvent(ctx, &domain.AuditEvent{
		ID:          uuid.New(),
		WorkspaceID: workspaceID,
		ActorID:     actorID,
		ActorType:   "user",
		Action:      "workspace.member_remove",
		Metadata:    map[string]any{"member_id": memberID.String()},
		CreatedAt:   time.Now().UTC(),
	})
	return nil
}

func (s *WorkspaceService) ListDomains(ctx context.Context, workspaceID uuid.UUID) ([]domain.Domain, error) {
	return s.repo.ListDomains(ctx, workspaceID)
}

func (s *WorkspaceService) AddDomain(ctx context.Context, workspaceID uuid.UUID, hostname string, actorID *uuid.UUID) (*domain.Domain, error) {
	hostname = strings.TrimSpace(strings.ToLower(hostname))
	hostname = strings.TrimPrefix(hostname, "https://")
	hostname = strings.TrimPrefix(hostname, "http://")
	hostname = strings.TrimRight(hostname, "/")

	if hostname == "" || len(hostname) > 253 || !hostnamePattern.MatchString(hostname) {
		return nil, fmt.Errorf("%w: invalid domain hostname", domain.ErrValidation)
	}

	d := &domain.Domain{
		ID:          uuid.New(),
		WorkspaceID: workspaceID,
		Hostname:    hostname,
		IsDefault:   false,
		CreatedAt:   time.Now().UTC(),
	}

	if err := s.repo.CreateDomain(ctx, d); err != nil {
		return nil, err
	}

	_ = s.repo.RecordAuditEvent(ctx, &domain.AuditEvent{
		ID:          uuid.New(),
		WorkspaceID: workspaceID,
		ActorID:     actorID,
		ActorType:   "user",
		Action:      "domain.create",
		Metadata:    map[string]any{"hostname": hostname},
		CreatedAt:   time.Now().UTC(),
	})

	return d, nil
}

func (s *WorkspaceService) DeleteDomain(ctx context.Context, workspaceID, domainID uuid.UUID, actorID *uuid.UUID) error {
	if err := s.repo.DeleteDomain(ctx, workspaceID, domainID); err != nil {
		return err
	}

	_ = s.repo.RecordAuditEvent(ctx, &domain.AuditEvent{
		ID:          uuid.New(),
		WorkspaceID: workspaceID,
		ActorID:     actorID,
		ActorType:   "user",
		Action:      "domain.delete",
		Metadata:    map[string]any{"domain_id": domainID.String()},
		CreatedAt:   time.Now().UTC(),
	})
	return nil
}
