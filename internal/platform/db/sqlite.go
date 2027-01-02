package db

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/relay/relay/internal/core/domain"
	"github.com/relay/relay/internal/core/ports"
	_ "modernc.org/sqlite"
)

//go:embed migrations/*.sql
var embedMigrations embed.FS

type SQLiteRepository struct {
	db *sqlConn
}

func NewSQLiteRepository(dsn string) (*SQLiteRepository, error) {
	rawDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}

	// Enable WAL mode & foreign keys
	if _, err := rawDB.Exec("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;"); err != nil {
		return nil, fmt.Errorf("pragma setup: %w", err)
	}

	repo := &SQLiteRepository{db: &sqlConn{raw: rawDB, dialect: "sqlite3"}}
	if err := repo.Migrate(); err != nil {
		return nil, fmt.Errorf("migrate db: %w", err)
	}

	return repo, nil
}

func (r *SQLiteRepository) Migrate() error {
	return runMigrations(r.db)
}

func (r *SQLiteRepository) Close() error {
	return r.db.Close()
}

func (r *SQLiteRepository) CreatePolicy(ctx context.Context, policy *domain.Policy) error {
	rulesJSON, err := json.Marshal(policy.Rules)
	if err != nil {
		return fmt.Errorf("marshal policy rules: %w", err)
	}

	_, err = r.db.ExecContext(ctx, `
		INSERT INTO policies (id, workspace_id, name, description, version, rules, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, policy.ID.String(), policy.WorkspaceID.String(), policy.Name, policy.Description, policy.Version, string(rulesJSON), policy.CreatedAt, policy.UpdatedAt)
	return err
}

func (r *SQLiteRepository) GetPolicyByID(ctx context.Context, id uuid.UUID) (*domain.Policy, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT id, workspace_id, name, description, version, rules, created_at, updated_at
		FROM policies
		WHERE id = ?
	`, id.String())

	var (
		pID, wsID, name, rulesStr string
		desc                      *string
		ver                       int
		created, updated          time.Time
	)

	if err := row.Scan(&pID, &wsID, &name, &desc, &ver, &rulesStr, &created, &updated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, domain.ErrNotFound
		}
		return nil, err
	}

	parsedID, _ := uuid.Parse(pID)
	parsedWsID, _ := uuid.Parse(wsID)

	rules, err := domain.ParsePolicyRules(rulesStr)
	if err != nil {
		return nil, fmt.Errorf("parse policy rules: %w", err)
	}

	var descStr string
	if desc != nil {
		descStr = *desc
	}

	return &domain.Policy{
		ID:          parsedID,
		WorkspaceID: parsedWsID,
		Name:        name,
		Description: descStr,
		Version:     ver,
		Rules:       rules,
		CreatedAt:   created,
		UpdatedAt:   updated,
	}, nil
}

func (r *SQLiteRepository) ListPolicies(ctx context.Context, workspaceID uuid.UUID) ([]domain.Policy, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, workspace_id, name, description, version, rules, created_at, updated_at
		FROM policies
		WHERE workspace_id = ?
		ORDER BY created_at DESC
	`, workspaceID.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []domain.Policy
	for rows.Next() {
		var (
			pID, wsID, name, rulesStr string
			desc                      *string
			ver                       int
			created, updated          time.Time
		)
		if err := rows.Scan(&pID, &wsID, &name, &desc, &ver, &rulesStr, &created, &updated); err != nil {
			return nil, err
		}

		pid, _ := uuid.Parse(pID)
		pwid, _ := uuid.Parse(wsID)
		rules, _ := domain.ParsePolicyRules(rulesStr)

		var descStr string
		if desc != nil {
			descStr = *desc
		}

		list = append(list, domain.Policy{
			ID:          pid,
			WorkspaceID: pwid,
			Name:        name,
			Description: descStr,
			Version:     ver,
			Rules:       rules,
			CreatedAt:   created,
			UpdatedAt:   updated,
		})
	}
	return list, nil
}

func (r *SQLiteRepository) CreateUser(ctx context.Context, user *domain.User, passwordHash string) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	_, err = tx.ExecContext(ctx, `
		INSERT INTO users (id, email, name, status, email_verified_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, user.ID.String(), user.Email, user.Name, user.Status, user.EmailVerifiedAt, user.CreatedAt, user.UpdatedAt)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return domain.ErrAlreadyExists
		}
		return err
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO user_credentials (user_id, password_hash, created_at, updated_at)
		VALUES (?, ?, ?, ?)
	`, user.ID.String(), passwordHash, user.CreatedAt, user.UpdatedAt)
	if err != nil {
		return err
	}

	// Provision an isolated workspace for the new user
	wsID := uuid.New()
	wsSlug := fmt.Sprintf("user-%s", user.ID.String())
	wsName := fmt.Sprintf("%s's Workspace", user.Name)
	_, err = tx.ExecContext(ctx, `
		INSERT INTO workspaces (id, name, slug, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?)
	`, wsID.String(), wsName, wsSlug, user.CreatedAt, user.UpdatedAt)
	if err != nil {
		return err
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO workspace_members (id, workspace_id, user_id, role, created_at)
		VALUES (?, ?, ?, ?, ?)
	`, uuid.New().String(), wsID.String(), user.ID.String(), string(domain.RoleOwner), user.CreatedAt)
	if err != nil {
		return err
	}

	return tx.Commit()
}

func (r *SQLiteRepository) CreateOIDCUser(ctx context.Context, user *domain.User, passwordHash, issuer, subject string) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	_, err = tx.ExecContext(ctx, `
		INSERT INTO users (id, email, name, status, email_verified_at, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, user.ID.String(), user.Email, user.Name, user.Status, user.EmailVerifiedAt, user.CreatedAt, user.UpdatedAt)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return domain.ErrAlreadyExists
		}
		return err
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO user_credentials (user_id, password_hash, created_at, updated_at)
		VALUES (?, ?, ?, ?)
	`, user.ID.String(), passwordHash, user.CreatedAt, user.UpdatedAt)
	if err != nil {
		return err
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO user_oidc_identities (id, user_id, issuer, subject, created_at)
		VALUES (?, ?, ?, ?, ?)
	`, uuid.New().String(), user.ID.String(), issuer, subject, user.CreatedAt)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return domain.ErrAlreadyExists
		}
		return err
	}

	wsID := uuid.New()
	wsSlug := fmt.Sprintf("user-%s", user.ID.String())
	wsName := fmt.Sprintf("%s's Workspace", user.Name)
	_, err = tx.ExecContext(ctx, `
		INSERT INTO workspaces (id, name, slug, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?)
	`, wsID.String(), wsName, wsSlug, user.CreatedAt, user.UpdatedAt)
	if err != nil {
		return err
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO workspace_members (id, workspace_id, user_id, role, created_at)
		VALUES (?, ?, ?, ?, ?)
	`, uuid.New().String(), wsID.String(), user.ID.String(), string(domain.RoleOwner), user.CreatedAt)
	if err != nil {
		return err
	}

	return tx.Commit()
}

func (r *SQLiteRepository) GetUserByOIDCIdentity(ctx context.Context, issuer, subject string) (*domain.User, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT u.id, u.email, u.name, u.status, u.email_verified_at, u.created_at, u.updated_at
		FROM user_oidc_identities oi
		JOIN users u ON u.id = oi.user_id
		WHERE oi.issuer = ? AND oi.subject = ?
	`, issuer, subject)

	var id, uEmail, name, status string
	var verifiedAt *time.Time
	var created, updated time.Time
	if err := row.Scan(&id, &uEmail, &name, &status, &verifiedAt, &created, &updated); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, domain.ErrNotFound
		}
		return nil, err
	}

	pid, _ := uuid.Parse(id)
	return &domain.User{
		ID:              pid,
		Email:           uEmail,
		Name:            name,
		Status:          status,
		EmailVerified:   verifiedAt != nil,
		EmailVerifiedAt: verifiedAt,
		CreatedAt:       created,
		UpdatedAt:       updated,
	}, nil
}

func (r *SQLiteRepository) GetUserPrimaryWorkspace(ctx context.Context, userID uuid.UUID) (uuid.UUID, domain.Role, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT workspace_id, role
		FROM workspace_members
		WHERE user_id = ?
		ORDER BY created_at ASC
		LIMIT 1
	`, userID.String())

	var wsIDStr, roleStr string
	if err := row.Scan(&wsIDStr, &roleStr); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return uuid.Nil, "", domain.ErrNotFound
		}
		return uuid.Nil, "", err
	}

	wsID, err := uuid.Parse(wsIDStr)
	if err != nil {
		return uuid.Nil, "", err
	}
	return wsID, domain.Role(roleStr), nil
}

func (r *SQLiteRepository) GetUserByEmail(ctx context.Context, email string) (*domain.User, string, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT u.id, u.email, u.name, u.status, u.email_verified_at, u.created_at, u.updated_at, c.password_hash
		FROM users u
		JOIN user_credentials c ON c.user_id = u.id
		WHERE u.email = ?
	`, email)

	var id, uEmail, name, status, hash string
	var verifiedAt *time.Time
	var created, updated time.Time
	if err := row.Scan(&id, &uEmail, &name, &status, &verifiedAt, &created, &updated, &hash); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, "", domain.ErrNotFound
		}
		return nil, "", err
	}

	pid, _ := uuid.Parse(id)
	user := &domain.User{
		ID:              pid,
		Email:           uEmail,
		Name:            name,
		Status:          status,
		EmailVerified:   verifiedAt != nil,
		EmailVerifiedAt: verifiedAt,
		CreatedAt:       created,
		UpdatedAt:       updated,
	}
	return user, hash, nil
}

func (r *SQLiteRepository) CreateEmailVerificationToken(ctx context.Context, tok *domain.EmailVerificationToken) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Invalidate prior unused tokens for this user so only the latest link is active
	_, err = tx.ExecContext(ctx, `
		DELETE FROM email_verification_tokens
		WHERE user_id = ? AND used_at IS NULL
	`, tok.UserID.String())
	if err != nil {
		return err
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO email_verification_tokens (id, user_id, token_hash, expires_at, used_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, tok.ID.String(), tok.UserID.String(), tok.TokenHash, tok.ExpiresAt, tok.UsedAt, tok.CreatedAt)
	if err != nil {
		return err
	}

	return tx.Commit()
}

func (r *SQLiteRepository) ConsumeEmailVerificationToken(ctx context.Context, tokenHash string, now time.Time) (*domain.User, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var tokID, userIDStr string
	var expiresAt time.Time
	err = tx.QueryRowContext(ctx, `
		SELECT id, user_id, expires_at
		FROM email_verification_tokens
		WHERE token_hash = ? AND used_at IS NULL
	`, tokenHash).Scan(&tokID, &userIDStr, &expiresAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, domain.ErrInvalidVerificationToken
		}
		return nil, err
	}
	if !expiresAt.After(now) {
		return nil, domain.ErrInvalidVerificationToken
	}

	res, err := tx.ExecContext(ctx, `
		UPDATE email_verification_tokens
		SET used_at = ?
		WHERE id = ? AND used_at IS NULL
	`, now, tokID)
	if err != nil {
		return nil, err
	}
	rows, err := res.RowsAffected()
	if err != nil || rows != 1 {
		return nil, domain.ErrInvalidVerificationToken
	}

	_, err = tx.ExecContext(ctx, `
		UPDATE users
		SET email_verified_at = COALESCE(email_verified_at, ?), updated_at = ?
		WHERE id = ?
	`, now, now, userIDStr)
	if err != nil {
		return nil, err
	}

	var id, uEmail, name, status string
	var verifiedAt *time.Time
	var created, updated time.Time
	err = tx.QueryRowContext(ctx, `
		SELECT id, email, name, status, email_verified_at, created_at, updated_at
		FROM users
		WHERE id = ?
	`, userIDStr).Scan(&id, &uEmail, &name, &status, &verifiedAt, &created, &updated)
	if err != nil {
		return nil, err
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}

	pid, _ := uuid.Parse(id)
	return &domain.User{
		ID:              pid,
		Email:           uEmail,
		Name:            name,
		Status:          status,
		EmailVerified:   verifiedAt != nil,
		EmailVerifiedAt: verifiedAt,
		CreatedAt:       created,
		UpdatedAt:       updated,
	}, nil
}

func (r *SQLiteRepository) CreateSession(ctx context.Context, s *domain.Session) error {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO user_sessions (id, user_id, workspace_id, session_hash, csrf_secret, ip, user_agent, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, s.ID.String(), s.UserID.String(), s.WorkspaceID.String(), s.SessionHash, s.CSRFToken, s.IP, s.UserAgent, s.ExpiresAt, s.CreatedAt)
	return err
}

func (r *SQLiteRepository) GetSessionByHash(ctx context.Context, sessionHash string) (*domain.Session, *domain.User, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT 
			s.id, s.user_id, s.workspace_id, wm.role, s.session_hash, s.csrf_secret, s.ip, s.user_agent, s.expires_at, s.created_at,
			u.id, u.email, u.name, u.status, u.email_verified_at, u.created_at, u.updated_at
		FROM user_sessions s
		JOIN users u ON u.id = s.user_id
		JOIN workspace_members wm ON wm.workspace_id = s.workspace_id AND wm.user_id = s.user_id
		WHERE s.session_hash = ?
	`, sessionHash)

	var (
		sID, sUserID, sWsID, roleStr, sHash, csrf, ip, ua string
		sExpires, sCreated                                time.Time
		uID, email, name, status                          string
		uVerifiedAt                                       *time.Time
		uCreated, uUpdated                                time.Time
	)

	err := row.Scan(
		&sID, &sUserID, &sWsID, &roleStr, &sHash, &csrf, &ip, &ua, &sExpires, &sCreated,
		&uID, &email, &name, &status, &uVerifiedAt, &uCreated, &uUpdated,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil, domain.ErrInvalidSession
		}
		return nil, nil, err
	}

	psid, _ := uuid.Parse(sID)
	puid, _ := uuid.Parse(sUserID)
	pwsid, _ := uuid.Parse(sWsID)

	session := &domain.Session{
		ID:          psid,
		UserID:      puid,
		WorkspaceID: pwsid,
		Role:        domain.Role(roleStr),
		SessionHash: sHash,
		CSRFToken:   csrf,
		IP:          ip,
		UserAgent:   ua,
		ExpiresAt:   sExpires,
		CreatedAt:   sCreated,
	}

	user := &domain.User{
		ID:              puid,
		Email:           email,
		Name:            name,
		Status:          status,
		EmailVerified:   uVerifiedAt != nil,
		EmailVerifiedAt: uVerifiedAt,
		CreatedAt:       uCreated,
		UpdatedAt:       uUpdated,
	}

	return session, user, nil
}

func (r *SQLiteRepository) DeleteSession(ctx context.Context, sessionID uuid.UUID) error {
	_, err := r.db.ExecContext(ctx, "DELETE FROM user_sessions WHERE id = ?", sessionID.String())
	return err
}

func (r *SQLiteRepository) CreateFileLink(ctx context.Context, res *domain.Resource, link *domain.ResourceLink, file *domain.FileResource) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var policyIDStr *string
	if res.PolicyID != nil {
		s := res.PolicyID.String()
		policyIDStr = &s
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO resources (
			id, workspace_id, created_by, policy_id, type, name, description, status,
			created_at, updated_at, expires_at, max_accesses, access_count, metadata
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, res.ID.String(), res.WorkspaceID.String(), nil, policyIDStr, string(res.Type), res.Name, res.Description,
		string(res.Status), res.CreatedAt, res.UpdatedAt, res.ExpiresAt, res.MaxAccesses, res.AccessCount, "{}")
	if err != nil {
		return err
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO resource_links (id, resource_id, domain_id, slug, enabled, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, link.ID.String(), link.ResourceID.String(), link.DomainID.String(), link.Slug, link.Enabled, link.CreatedAt)
	if err != nil {
		return err
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO file_resources (resource_id, storage_key, filename, size_bytes, content_type, cipher, cipher_version, nonce, sha256_hash)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, file.ResourceID.String(), file.StorageKey, file.Filename, file.SizeBytes, file.ContentType, file.Cipher, file.CipherVersion, file.Nonce, file.SHA256Hash)
	if err != nil {
		return err
	}

	return tx.Commit()
}

func (r *SQLiteRepository) ResolveFile(ctx context.Context, domainID uuid.UUID, slug string) (*domain.Resource, *domain.ResourceLink, *domain.FileResource, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT 
			r.id, r.workspace_id, r.policy_id, r.type, r.name, r.status, r.created_at, r.updated_at, r.expires_at, r.max_accesses, r.access_count,
			l.id, l.resource_id, l.domain_id, l.slug, l.enabled, l.created_at,
			f.storage_key, f.filename, f.size_bytes, f.content_type, f.cipher, f.cipher_version, f.nonce, f.sha256_hash
		FROM resource_links l
		JOIN resources r ON r.id = l.resource_id
		JOIN file_resources f ON f.resource_id = r.id
		WHERE l.domain_id = ? AND l.slug = ? AND l.enabled = TRUE
	`, domainID.String(), slug)

	var (
		rID, wsID, rType, rName, rStatus string
		policyIDStr                      *string
		rCreated, rUpdated               time.Time
		rExpires                         *time.Time
		rMax                             *int64
		rAccessCount                     int64

		lID, lResID, lDomID, lSlug string
		lEnabled                   bool
		lCreated                   time.Time

		storageKey, filename, contentType, cipher, sha256 string
		sizeBytes                                         int64
		cipherVer                                         int
		nonce                                             []byte
	)

	err := row.Scan(
		&rID, &wsID, &policyIDStr, &rType, &rName, &rStatus, &rCreated, &rUpdated, &rExpires, &rMax, &rAccessCount,
		&lID, &lResID, &lDomID, &lSlug, &lEnabled, &lCreated,
		&storageKey, &filename, &sizeBytes, &contentType, &cipher, &cipherVer, &nonce, &sha256,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil, nil, domain.ErrNotFound
		}
		return nil, nil, nil, err
	}

	prid, _ := uuid.Parse(rID)
	pwid, _ := uuid.Parse(wsID)
	plid, _ := uuid.Parse(lID)
	pldomid, _ := uuid.Parse(lDomID)

	var polID *uuid.UUID
	if policyIDStr != nil {
		u, _ := uuid.Parse(*policyIDStr)
		polID = &u
	}

	res := &domain.Resource{
		ID:          prid,
		WorkspaceID: pwid,
		PolicyID:    polID,
		Type:        domain.ResourceType(rType),
		Name:        rName,
		Status:      domain.ResourceStatus(rStatus),
		CreatedAt:   rCreated,
		UpdatedAt:   rUpdated,
		ExpiresAt:   rExpires,
		MaxAccesses: rMax,
		AccessCount: rAccessCount,
	}

	link := &domain.ResourceLink{
		ID:         plid,
		ResourceID: prid,
		DomainID:   pldomid,
		Slug:       lSlug,
		Enabled:    lEnabled,
		CreatedAt:  lCreated,
	}

	fileMeta := &domain.FileResource{
		ResourceID:    prid,
		StorageKey:    storageKey,
		Filename:      filename,
		SizeBytes:     sizeBytes,
		ContentType:   contentType,
		Cipher:        cipher,
		CipherVersion: cipherVer,
		Nonce:         nonce,
		SHA256Hash:    sha256,
	}

	return res, link, fileMeta, nil
}

func (r *SQLiteRepository) CreateRequestPortal(ctx context.Context, res *domain.Resource, link *domain.ResourceLink, req *domain.RequestResource) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	_, err = tx.ExecContext(ctx, `
		INSERT INTO resources (
			id, workspace_id, created_by, type, name, description, status,
			created_at, updated_at, expires_at, max_accesses, access_count, metadata
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, res.ID.String(), res.WorkspaceID.String(), nil, string(res.Type), res.Name, "",
		string(res.Status), res.CreatedAt, res.UpdatedAt, res.ExpiresAt, nil, 0, "{}")
	if err != nil {
		return err
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO resource_links (id, resource_id, domain_id, slug, enabled, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, link.ID.String(), link.ResourceID.String(), link.DomainID.String(), link.Slug, link.Enabled, link.CreatedAt)
	if err != nil {
		return err
	}

	_, err = tx.ExecContext(ctx, `
		INSERT INTO request_resources (resource_id, public_key)
		VALUES (?, ?)
	`, req.ResourceID.String(), req.PublicKey)
	if err != nil {
		return err
	}

	return tx.Commit()
}

func (r *SQLiteRepository) ResolveRequest(ctx context.Context, domainID uuid.UUID, slug string) (*domain.Resource, *domain.ResourceLink, *domain.RequestResource, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT 
			r.id, r.workspace_id, r.type, r.name, r.status, r.created_at, r.updated_at, r.expires_at,
			l.id, l.resource_id, l.domain_id, l.slug, l.enabled, l.created_at,
			rq.public_key, rq.submitted_at, rq.encrypted_payload, rq.encrypted_key, rq.nonce
		FROM resource_links l
		JOIN resources r ON r.id = l.resource_id
		JOIN request_resources rq ON rq.resource_id = r.id
		WHERE l.domain_id = ? AND l.slug = ? AND l.enabled = TRUE
	`, domainID.String(), slug)

	var (
		rID, wsID, rType, rName, rStatus string
		rCreated, rUpdated               time.Time
		rExpires                         *time.Time

		lID, lResID, lDomID, lSlug string
		lEnabled                   bool
		lCreated                   time.Time

		pubKey                     string
		submittedAt                *time.Time
		encPayload, encKey, nonce []byte
	)

	err := row.Scan(
		&rID, &wsID, &rType, &rName, &rStatus, &rCreated, &rUpdated, &rExpires,
		&lID, &lResID, &lDomID, &lSlug, &lEnabled, &lCreated,
		&pubKey, &submittedAt, &encPayload, &encKey, &nonce,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil, nil, domain.ErrNotFound
		}
		return nil, nil, nil, err
	}

	prid, _ := uuid.Parse(rID)
	pwid, _ := uuid.Parse(wsID)
	plid, _ := uuid.Parse(lID)
	pldomid, _ := uuid.Parse(lDomID)

	res := &domain.Resource{
		ID:          prid,
		WorkspaceID: pwid,
		Type:        domain.ResourceType(rType),
		Name:        rName,
		Status:      domain.ResourceStatus(rStatus),
		CreatedAt:   rCreated,
		UpdatedAt:   rUpdated,
		ExpiresAt:   rExpires,
	}

	link := &domain.ResourceLink{
		ID:         plid,
		ResourceID: prid,
		DomainID:   pldomid,
		Slug:       lSlug,
		Enabled:    lEnabled,
		CreatedAt:  lCreated,
	}

	req := &domain.RequestResource{
		ResourceID:       prid,
		PublicKey:        pubKey,
		SubmittedAt:      submittedAt,
		EncryptedPayload: encPayload,
		EncryptedKey:     encKey,
		Nonce:            nonce,
	}

	return res, link, req, nil
}

func (r *SQLiteRepository) FulfillRequest(ctx context.Context, resourceID uuid.UUID, payload, encKey, nonce []byte) error {
	now := time.Now().UTC()
	_, err := r.db.ExecContext(ctx, `
		UPDATE request_resources
		SET submitted_at = ?, encrypted_payload = ?, encrypted_key = ?, nonce = ?
		WHERE resource_id = ? AND submitted_at IS NULL
	`, now, payload, encKey, nonce, resourceID.String())
	return err
}

func (r *SQLiteRepository) CreateWebhook(ctx context.Context, wh *domain.Webhook) error {
	eventsStr := strings.Join(wh.Events, ",")
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO webhooks (id, workspace_id, url, secret, events, active, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`, wh.ID.String(), wh.WorkspaceID.String(), wh.URL, wh.Secret, eventsStr, wh.Active, wh.CreatedAt)
	return err
}

func (r *SQLiteRepository) ListWebhooks(ctx context.Context, workspaceID uuid.UUID) ([]domain.Webhook, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, workspace_id, url, secret, events, active, created_at
		FROM webhooks
		WHERE workspace_id = ? AND active = TRUE
	`, workspaceID.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var hooks []domain.Webhook
	for rows.Next() {
		var id, wsID, url, secret, events string
		var active bool
		var created time.Time

		if err := rows.Scan(&id, &wsID, &url, &secret, &events, &active, &created); err != nil {
			return nil, err
		}

		pid, _ := uuid.Parse(id)
		pwid, _ := uuid.Parse(wsID)

		hooks = append(hooks, domain.Webhook{
			ID:          pid,
			WorkspaceID: pwid,
			URL:         url,
			Secret:      secret,
			Events:      strings.Split(events, ","),
			Active:      active,
			CreatedAt:   created,
		})
	}
	return hooks, nil
}

func (r *SQLiteRepository) DeleteWebhook(ctx context.Context, workspaceID, id uuid.UUID) error {
	res, err := r.db.ExecContext(ctx, "DELETE FROM webhooks WHERE id = ? AND workspace_id = ?", id.String(), workspaceID.String())
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (r *SQLiteRepository) DeletePolicy(ctx context.Context, workspaceID, id uuid.UUID) error {
	res, err := r.db.ExecContext(ctx, "DELETE FROM policies WHERE id = ? AND workspace_id = ?", id.String(), workspaceID.String())
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (r *SQLiteRepository) GetOrCreateDefaultWorkspace(ctx context.Context) (*domain.Workspace, *domain.Domain, error) {
	var ws domain.Workspace
	var wsID, wsName, wsSlug string
	var wsCreated, wsUpdated time.Time

	row := r.db.QueryRowContext(ctx, "SELECT id, name, slug, created_at, updated_at FROM workspaces WHERE slug = 'default'")
	err := row.Scan(&wsID, &wsName, &wsSlug, &wsCreated, &wsUpdated)

	if errors.Is(err, sql.ErrNoRows) {
		newID := uuid.New()
		now := time.Now().UTC()
		_, err = r.db.ExecContext(ctx,
			"INSERT INTO workspaces (id, name, slug, created_at, updated_at) VALUES (?, ?, ?, ?, ?)",
			newID.String(), "Default Workspace", "default", now, now,
		)
		if err != nil {
			return nil, nil, fmt.Errorf("create default workspace: %w", err)
		}
		ws = domain.Workspace{
			ID:        newID,
			Name:      "Default Workspace",
			Slug:      "default",
			CreatedAt: now,
			UpdatedAt: now,
		}

		// Create default domain
		domID := uuid.New()
		_, err = r.db.ExecContext(ctx,
			"INSERT INTO domains (id, workspace_id, hostname, is_default, created_at) VALUES (?, ?, ?, ?, ?)",
			domID.String(), newID.String(), "localhost", true, now,
		)
		if err != nil {
			return nil, nil, fmt.Errorf("create default domain: %w", err)
		}

		dom := &domain.Domain{
			ID:          domID,
			WorkspaceID: newID,
			Hostname:    "localhost",
			IsDefault:   true,
			CreatedAt:   now,
		}
		return &ws, dom, nil
	} else if err != nil {
		return nil, nil, err
	}

	parsedID, _ := uuid.Parse(wsID)
	ws = domain.Workspace{
		ID:        parsedID,
		Name:      wsName,
		Slug:      wsSlug,
		CreatedAt: wsCreated,
		UpdatedAt: wsUpdated,
	}

	var dID, dHost string
	var dDef bool
	var dCreated time.Time
	err = r.db.QueryRowContext(ctx, "SELECT id, hostname, is_default, created_at FROM domains WHERE workspace_id = ? AND is_default = TRUE", wsID).
		Scan(&dID, &dHost, &dDef, &dCreated)
	if err != nil {
		return nil, nil, err
	}

	domParsedID, _ := uuid.Parse(dID)
	dom := &domain.Domain{
		ID:          domParsedID,
		WorkspaceID: parsedID,
		Hostname:    dHost,
		IsDefault:   dDef,
		CreatedAt:   dCreated,
	}

	return &ws, dom, nil
}

func (r *SQLiteRepository) GetDomainByHostname(ctx context.Context, hostname string) (*domain.Domain, error) {
	var id, wsID, host string
	var isDef bool
	var created time.Time

	row := r.db.QueryRowContext(ctx, "SELECT id, workspace_id, hostname, is_default, created_at FROM domains WHERE hostname = ?", hostname)
	if err := row.Scan(&id, &wsID, &host, &isDef, &created); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, domain.ErrNotFound
		}
		return nil, err
	}

	domID, _ := uuid.Parse(id)
	workspaceID, _ := uuid.Parse(wsID)

	return &domain.Domain{
		ID:          domID,
		WorkspaceID: workspaceID,
		Hostname:    host,
		IsDefault:   isDef,
		CreatedAt:   created,
	}, nil
}

func (r *SQLiteRepository) CreateSecretLink(ctx context.Context, res *domain.Resource, link *domain.ResourceLink, secret *domain.SecretResource) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Insert resource
	var policyIDStr *string
	if res.PolicyID != nil {
		s := res.PolicyID.String()
		policyIDStr = &s
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO resources (
			id, workspace_id, created_by, policy_id, type, name, description, status,
			created_at, updated_at, expires_at, max_accesses, access_count, metadata
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		res.ID.String(), res.WorkspaceID.String(), nil, policyIDStr, string(res.Type), res.Name, res.Description,
		string(res.Status), res.CreatedAt, res.UpdatedAt, res.ExpiresAt, res.MaxAccesses, res.AccessCount, "{}",
	)
	if err != nil {
		return fmt.Errorf("insert secret resource: %w", err)
	}

	// Insert link
	_, err = tx.ExecContext(ctx, `
		INSERT INTO resource_links (id, resource_id, domain_id, slug, enabled, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, link.ID.String(), link.ResourceID.String(), link.DomainID.String(), link.Slug, link.Enabled, link.CreatedAt)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return domain.ErrAlreadyExists
		}
		return fmt.Errorf("insert secret link: %w", err)
	}

	// Insert secret_resources
	_, err = tx.ExecContext(ctx, `
		INSERT INTO secret_resources (
			resource_id, ciphertext, cipher, cipher_version, nonce, wrapped_dek, salt, kdf_params, encrypted_metadata, destroy_after_read
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		secret.ResourceID.String(), secret.Ciphertext, secret.Cipher, secret.CipherVersion, secret.Nonce,
		secret.WrappedDEK, secret.Salt, secret.KDFParams, secret.EncryptedMetadata, secret.DestroyAfterRead,
	)
	if err != nil {
		return fmt.Errorf("insert secret details: %w", err)
	}

	return tx.Commit()
}

func (r *SQLiteRepository) ResolveSecret(ctx context.Context, domainID uuid.UUID, slug string) (*ports.ResolvedSecret, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT 
			r.id, r.workspace_id, r.type, r.name, r.status, r.created_at, r.updated_at, r.expires_at, r.revoked_at, r.max_accesses, r.access_count,
			l.id, l.resource_id, l.domain_id, l.slug, l.enabled, l.created_at,
			s.ciphertext, s.cipher, s.cipher_version, s.nonce, s.wrapped_dek, s.salt, s.kdf_params, s.encrypted_metadata, s.destroy_after_read, s.consumed_at
		FROM resource_links l
		JOIN resources r ON r.id = l.resource_id
		JOIN secret_resources s ON s.resource_id = r.id
		WHERE l.domain_id = ? AND l.slug = ? AND l.enabled = TRUE
	`, domainID.String(), slug)

	var (
		rID, rWsID, rType, rStatus string
		rName                      *string
		rCreated, rUpdated         time.Time
		rExpires, rRevoked         *time.Time
		rMax                       *int64
		rAccessCount               int64

		lID, lResID, lDomID, lSlug string
		lEnabled                   bool
		lCreated                   time.Time

		ciphertext, nonce             []byte
		cipherName                    string
		cipherVer                     int
		wrappedDEK, salt, encMeta     []byte
		kdfParams                     *string
		destroyAfterRead              bool
		consumedAt                    *time.Time
	)

	err := row.Scan(
		&rID, &rWsID, &rType, &rName, &rStatus, &rCreated, &rUpdated, &rExpires, &rRevoked, &rMax, &rAccessCount,
		&lID, &lResID, &lDomID, &lSlug, &lEnabled, &lCreated,
		&ciphertext, &cipherName, &cipherVer, &nonce, &wrappedDEK, &salt, &kdfParams, &encMeta, &destroyAfterRead, &consumedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, domain.ErrNotFound
		}
		return nil, err
	}

	if consumedAt != nil {
		return nil, domain.ErrSecretAlreadyConsumed
	}

	parsedRID, _ := uuid.Parse(rID)
	parsedRWsID, _ := uuid.Parse(rWsID)
	parsedLID, _ := uuid.Parse(lID)
	parsedLDomID, _ := uuid.Parse(lDomID)

	var nameStr string
	if rName != nil {
		nameStr = *rName
	}
	var kdfStr string
	if kdfParams != nil {
		kdfStr = *kdfParams
	}

	res := &domain.Resource{
		ID:          parsedRID,
		WorkspaceID: parsedRWsID,
		Type:        domain.ResourceType(rType),
		Name:        nameStr,
		Status:      domain.ResourceStatus(rStatus),
		CreatedAt:   rCreated,
		UpdatedAt:   rUpdated,
		ExpiresAt:   rExpires,
		RevokedAt:   rRevoked,
		MaxAccesses: rMax,
		AccessCount: rAccessCount,
	}

	link := &domain.ResourceLink{
		ID:         parsedLID,
		ResourceID: parsedRID,
		DomainID:   parsedLDomID,
		Slug:       lSlug,
		Enabled:    lEnabled,
		CreatedAt:  lCreated,
	}

	secret := &domain.SecretResource{
		ResourceID:        parsedRID,
		Ciphertext:        ciphertext,
		Cipher:            cipherName,
		CipherVersion:     cipherVer,
		Nonce:             nonce,
		WrappedDEK:        wrappedDEK,
		Salt:              salt,
		KDFParams:         kdfStr,
		EncryptedMetadata: encMeta,
		DestroyAfterRead:  destroyAfterRead,
		ConsumedAt:        consumedAt,
	}

	return &ports.ResolvedSecret{
		Resource: res,
		Link:     link,
		Secret:   secret,
	}, nil
}

// ConsumeSecret performs atomic burn-after-read update in SQL
func (r *SQLiteRepository) ConsumeSecret(ctx context.Context, resourceID uuid.UUID) (*domain.SecretResource, error) {
	now := time.Now().UTC()
	row := r.db.QueryRowContext(ctx, `
		UPDATE secret_resources
		SET consumed_at = ?
		WHERE resource_id = ? AND consumed_at IS NULL
		RETURNING ciphertext, cipher, cipher_version, nonce, wrapped_dek, salt, kdf_params, encrypted_metadata, destroy_after_read, consumed_at
	`, now, resourceID.String())

	var (
		ciphertext, nonce         []byte
		cipherName                string
		cipherVer                 int
		wrappedDEK, salt, encMeta []byte
		kdfParams                 *string
		destroyAfterRead          bool
		consumedAt                *time.Time
	)

	err := row.Scan(&ciphertext, &cipherName, &cipherVer, &nonce, &wrappedDEK, &salt, &kdfParams, &encMeta, &destroyAfterRead, &consumedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, domain.ErrSecretAlreadyConsumed
		}
		return nil, err
	}

	// Also mark root resource as consumed
	_, _ = r.db.ExecContext(ctx, "UPDATE resources SET status = 'consumed' WHERE id = ?", resourceID.String())

	var kdfStr string
	if kdfParams != nil {
		kdfStr = *kdfParams
	}

	return &domain.SecretResource{
		ResourceID:        resourceID,
		Ciphertext:        ciphertext,
		Cipher:            cipherName,
		CipherVersion:     cipherVer,
		Nonce:             nonce,
		WrappedDEK:        wrappedDEK,
		Salt:              salt,
		KDFParams:         kdfStr,
		EncryptedMetadata: encMeta,
		DestroyAfterRead:  destroyAfterRead,
		ConsumedAt:        consumedAt,
	}, nil
}

func (r *SQLiteRepository) CreateRedirectLink(ctx context.Context, res *domain.Resource, link *domain.ResourceLink, redir *domain.RedirectResource) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Insert resource
	var policyIDStr *string
	if res.PolicyID != nil {
		s := res.PolicyID.String()
		policyIDStr = &s
	}
	_, err = tx.ExecContext(ctx, `
		INSERT INTO resources (
			id, workspace_id, created_by, policy_id, type, name, description, status,
			created_at, updated_at, expires_at, max_accesses, access_count, metadata
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		res.ID.String(), res.WorkspaceID.String(), nil, policyIDStr, string(res.Type), res.Name, res.Description,
		string(res.Status), res.CreatedAt, res.UpdatedAt, res.ExpiresAt, res.MaxAccesses, res.AccessCount, "{}",
	)
	if err != nil {
		return fmt.Errorf("insert resource: %w", err)
	}

	// Insert link
	_, err = tx.ExecContext(ctx, `
		INSERT INTO resource_links (id, resource_id, domain_id, slug, enabled, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, link.ID.String(), link.ResourceID.String(), link.DomainID.String(), link.Slug, link.Enabled, link.CreatedAt)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return domain.ErrAlreadyExists
		}
		return fmt.Errorf("insert link: %w", err)
	}

	// Insert redirect
	_, err = tx.ExecContext(ctx, `
		INSERT INTO redirect_resources (resource_id, destination_url, redirect_code, preserve_query, fallback_url)
		VALUES (?, ?, ?, ?, ?)
	`, redir.ResourceID.String(), redir.DestinationURL, redir.RedirectCode, redir.PreserveQuery, redir.FallbackURL)
	if err != nil {
		return fmt.Errorf("insert redirect: %w", err)
	}

	return tx.Commit()
}

func (r *SQLiteRepository) ResolveLink(ctx context.Context, domainID uuid.UUID, slug string) (*ports.ResolvedRedirect, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT 
			r.id, r.workspace_id, r.policy_id, r.type, r.status, r.created_at, r.updated_at, r.expires_at, r.revoked_at, r.max_accesses, r.access_count,
			l.id, l.resource_id, l.domain_id, l.slug, l.enabled, l.created_at,
			red.destination_url, red.redirect_code, red.preserve_query, red.fallback_url
		FROM resource_links l
		JOIN resources r ON r.id = l.resource_id
		JOIN redirect_resources red ON red.resource_id = r.id
		WHERE l.domain_id = ? AND l.slug = ? AND l.enabled = TRUE
	`, domainID.String(), slug)

	var (
		rID, rWsID, rType, rStatus string
		rPolicyID                  *string
		rCreated, rUpdated         time.Time
		rExpires, rRevoked         *time.Time
		rMax                       *int64
		rAccessCount               int64

		lID, lResID, lDomID, lSlug string
		lEnabled                   bool
		lCreated                   time.Time

		destURL     string
		redirCode   int
		presQuery   bool
		fallbackURL *string
	)

	err := row.Scan(
		&rID, &rWsID, &rPolicyID, &rType, &rStatus, &rCreated, &rUpdated, &rExpires, &rRevoked, &rMax, &rAccessCount,
		&lID, &lResID, &lDomID, &lSlug, &lEnabled, &lCreated,
		&destURL, &redirCode, &presQuery, &fallbackURL,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, domain.ErrNotFound
		}
		return nil, err
	}

	parsedRID, _ := uuid.Parse(rID)
	parsedRWsID, _ := uuid.Parse(rWsID)
	parsedLID, _ := uuid.Parse(lID)
	parsedLDomID, _ := uuid.Parse(lDomID)

	var parsedPolicyID *uuid.UUID
	if rPolicyID != nil {
		u, _ := uuid.Parse(*rPolicyID)
		parsedPolicyID = &u
	}

	res := &domain.Resource{
		ID:          parsedRID,
		WorkspaceID: parsedRWsID,
		PolicyID:    parsedPolicyID,
		Type:        domain.ResourceType(rType),
		Status:      domain.ResourceStatus(rStatus),
		CreatedAt:   rCreated,
		UpdatedAt:   rUpdated,
		ExpiresAt:   rExpires,
		RevokedAt:   rRevoked,
		MaxAccesses: rMax,
		AccessCount: rAccessCount,
	}

	link := &domain.ResourceLink{
		ID:         parsedLID,
		ResourceID: parsedRID,
		DomainID:   parsedLDomID,
		Slug:       lSlug,
		Enabled:    lEnabled,
		CreatedAt:  lCreated,
	}

	redir := &domain.RedirectResource{
		ResourceID:    parsedRID,
		DestinationURL: destURL,
		RedirectCode:  redirCode,
		PreserveQuery: presQuery,
		FallbackURL:   fallbackURL,
	}

	return &ports.ResolvedRedirect{
		Resource: res,
		Link:     link,
		Redirect: redir,
	}, nil
}

func (r *SQLiteRepository) GetResourceByID(ctx context.Context, id uuid.UUID) (*domain.Resource, error) {
	row := r.db.QueryRowContext(ctx, "SELECT id, workspace_id, type, status, created_at, updated_at, expires_at, max_accesses, access_count FROM resources WHERE id = ?", id.String())
	var rid, wid, rtype, status string
	var created, updated time.Time
	var expires *time.Time
	var max *int64
	var count int64
	if err := row.Scan(&rid, &wid, &rtype, &status, &created, &updated, &expires, &max, &count); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, domain.ErrNotFound
		}
		return nil, err
	}
	prid, _ := uuid.Parse(rid)
	pwid, _ := uuid.Parse(wid)
	return &domain.Resource{
		ID:          prid,
		WorkspaceID: pwid,
		Type:        domain.ResourceType(rtype),
		Status:      domain.ResourceStatus(status),
		CreatedAt:   created,
		UpdatedAt:   updated,
		ExpiresAt:   expires,
		MaxAccesses: max,
		AccessCount: count,
	}, nil
}

func (r *SQLiteRepository) IncrementAccessCount(ctx context.Context, resourceID uuid.UUID) error {
	_, err := r.db.ExecContext(ctx, "UPDATE resources SET access_count = access_count + 1 WHERE id = ?", resourceID.String())
	return err
}

// ConsumeResourceAccess atomically checks status and max_accesses and increments access_count in a single conditional write.
func (r *SQLiteRepository) ConsumeResourceAccess(ctx context.Context, resourceID uuid.UUID) (int64, error) {
	res, err := r.db.ExecContext(ctx, `
		UPDATE resources
		SET access_count = access_count + 1
		WHERE id = ?
		  AND status = 'active'
		  AND (max_accesses IS NULL OR access_count < max_accesses)
	`, resourceID.String())
	if err != nil {
		return 0, err
	}

	rows, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}

	var status string
	var maxAccess *int64
	var accessCount int64
	row := r.db.QueryRowContext(ctx, "SELECT status, max_accesses, access_count FROM resources WHERE id = ?", resourceID.String())
	if scanErr := row.Scan(&status, &maxAccess, &accessCount); scanErr != nil {
		if errors.Is(scanErr, sql.ErrNoRows) {
			return 0, domain.ErrNotFound
		}
		return 0, scanErr
	}

	if rows == 0 {
		if status != string(domain.StatusActive) {
			return accessCount, domain.ErrRevoked
		}
		if maxAccess != nil && accessCount >= *maxAccess {
			return accessCount, domain.ErrMaxAccessCount
		}
		return accessCount, domain.ErrNotFound
	}

	return accessCount, nil
}

func (r *SQLiteRepository) DeleteLink(ctx context.Context, workspaceID, id uuid.UUID) (uuid.UUID, string, error) {
	if workspaceID == uuid.Nil {
		return uuid.Nil, "", domain.ErrNotFound
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return uuid.Nil, "", err
	}
	defer tx.Rollback()

	var domainIDStr, slug string
	err = tx.QueryRowContext(ctx, `
		SELECT l.domain_id, l.slug
		FROM resource_links l
		JOIN resources r ON r.id = l.resource_id
		WHERE l.id = ? AND r.workspace_id = ?
	`, id.String(), workspaceID.String()).Scan(&domainIDStr, &slug)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return uuid.Nil, "", domain.ErrNotFound
		}
		return uuid.Nil, "", err
	}

	res, err := tx.ExecContext(ctx, `
		DELETE FROM resource_links
		WHERE id = ? AND resource_id IN (SELECT id FROM resources WHERE workspace_id = ?)
	`, id.String(), workspaceID.String())
	if err != nil {
		return uuid.Nil, "", err
	}
	rowsAffected, err := res.RowsAffected()
	if err != nil {
		return uuid.Nil, "", err
	}
	if rowsAffected == 0 {
		return uuid.Nil, "", domain.ErrNotFound
	}

	if err := tx.Commit(); err != nil {
		return uuid.Nil, "", err
	}

	domainID, _ := uuid.Parse(domainIDStr)
	return domainID, slug, nil
}

func (r *SQLiteRepository) GetLinkByID(ctx context.Context, workspaceID, id uuid.UUID) (*domain.LinkItem, error) {
	if workspaceID == uuid.Nil {
		return nil, domain.ErrNotFound
	}

	row := r.db.QueryRowContext(ctx, `
		SELECT
			l.id, l.resource_id, l.slug, d.hostname, res.type, COALESCE(red.destination_url, ''),
			l.enabled, res.access_count, res.max_accesses, res.expires_at, l.created_at
		FROM resource_links l
		JOIN resources res ON res.id = l.resource_id
		JOIN domains d ON d.id = l.domain_id
		LEFT JOIN redirect_resources red ON red.resource_id = res.id
		WHERE l.id = ? AND res.workspace_id = ?
	`, id.String(), workspaceID.String())

	var (
		lid, rid, slug, hostname, resType, dest string
		enabled                                 bool
		accessCount                             int64
		maxAccess                               *int64
		expiresAt                               *time.Time
		createdAt                               time.Time
	)
	if err := row.Scan(&lid, &rid, &slug, &hostname, &resType, &dest, &enabled, &accessCount, &maxAccess, &expiresAt, &createdAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, domain.ErrNotFound
		}
		return nil, err
	}

	plid, _ := uuid.Parse(lid)
	prid, _ := uuid.Parse(rid)
	return &domain.LinkItem{
		LinkID:         plid,
		ResourceID:     prid,
		Slug:           slug,
		Hostname:       hostname,
		Type:           resType,
		DestinationURL: dest,
		Enabled:        enabled,
		AccessCount:    accessCount,
		MaxAccesses:    maxAccess,
		ExpiresAt:      expiresAt,
		CreatedAt:      createdAt,
	}, nil
}

func (r *SQLiteRepository) UpdateLink(ctx context.Context, workspaceID, id uuid.UUID, patch domain.LinkPatch) (uuid.UUID, string, error) {
	if workspaceID == uuid.Nil {
		return uuid.Nil, "", domain.ErrNotFound
	}

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return uuid.Nil, "", err
	}
	defer tx.Rollback()

	var resourceIDStr, domainIDStr, slug, resType string
	err = tx.QueryRowContext(ctx, `
		SELECT l.resource_id, l.domain_id, l.slug, r.type
		FROM resource_links l
		JOIN resources r ON r.id = l.resource_id
		WHERE l.id = ? AND r.workspace_id = ?
	`, id.String(), workspaceID.String()).Scan(&resourceIDStr, &domainIDStr, &slug, &resType)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return uuid.Nil, "", domain.ErrNotFound
		}
		return uuid.Nil, "", err
	}

	now := time.Now().UTC()

	if patch.Enabled != nil {
		if _, err := tx.ExecContext(ctx, `UPDATE resource_links SET enabled = ? WHERE id = ?`, *patch.Enabled, id.String()); err != nil {
			return uuid.Nil, "", err
		}
	}

	if patch.ClearExpiresAt {
		if _, err := tx.ExecContext(ctx, `UPDATE resources SET expires_at = NULL, updated_at = ? WHERE id = ?`, now, resourceIDStr); err != nil {
			return uuid.Nil, "", err
		}
	} else if patch.ExpiresAt != nil {
		if _, err := tx.ExecContext(ctx, `UPDATE resources SET expires_at = ?, updated_at = ? WHERE id = ?`, *patch.ExpiresAt, now, resourceIDStr); err != nil {
			return uuid.Nil, "", err
		}
	}

	if patch.ClearMaxAccess {
		if _, err := tx.ExecContext(ctx, `UPDATE resources SET max_accesses = NULL, updated_at = ? WHERE id = ?`, now, resourceIDStr); err != nil {
			return uuid.Nil, "", err
		}
	} else if patch.MaxAccesses != nil {
		if _, err := tx.ExecContext(ctx, `UPDATE resources SET max_accesses = ?, updated_at = ? WHERE id = ?`, *patch.MaxAccesses, now, resourceIDStr); err != nil {
			return uuid.Nil, "", err
		}
	}

	if patch.DestinationURL != nil && resType == string(domain.ResourceTypeRedirect) {
		if _, err := tx.ExecContext(ctx, `UPDATE redirect_resources SET destination_url = ? WHERE resource_id = ?`, *patch.DestinationURL, resourceIDStr); err != nil {
			return uuid.Nil, "", err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE resources SET updated_at = ? WHERE id = ?`, now, resourceIDStr); err != nil {
			return uuid.Nil, "", err
		}
	}

	if err := tx.Commit(); err != nil {
		return uuid.Nil, "", err
	}

	domainID, _ := uuid.Parse(domainIDStr)
	return domainID, slug, nil
}

func (r *SQLiteRepository) ListLinks(ctx context.Context, workspaceID uuid.UUID) ([]domain.LinkItem, error) {
	if workspaceID == uuid.Nil {
		ws, _, err := r.GetOrCreateDefaultWorkspace(ctx)
		if err != nil {
			return nil, err
		}
		workspaceID = ws.ID
	}

	rows, err := r.db.QueryContext(ctx, `
		SELECT 
			l.id, l.resource_id, l.slug, d.hostname, res.type, COALESCE(red.destination_url, ''),
			l.enabled, res.access_count, res.max_accesses, res.expires_at, l.created_at
		FROM resource_links l
		JOIN resources res ON res.id = l.resource_id
		JOIN domains d ON d.id = l.domain_id
		LEFT JOIN redirect_resources red ON red.resource_id = res.id
		WHERE res.workspace_id = ?
		ORDER BY l.created_at DESC
	`, workspaceID.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var items []domain.LinkItem
	for rows.Next() {
		var (
			lid, rid, slug, hostname, resType, dest string
			enabled                                 bool
			accessCount                             int64
			maxAccess                               *int64
			expiresAt                               *time.Time
			createdAt                               time.Time
		)
		if err := rows.Scan(&lid, &rid, &slug, &hostname, &resType, &dest, &enabled, &accessCount, &maxAccess, &expiresAt, &createdAt); err != nil {
			return nil, err
		}
		plid, _ := uuid.Parse(lid)
		prid, _ := uuid.Parse(rid)

		items = append(items, domain.LinkItem{
			LinkID:         plid,
			ResourceID:     prid,
			Slug:           slug,
			Hostname:       hostname,
			Type:           resType,
			DestinationURL: dest,
			Enabled:        enabled,
			AccessCount:    accessCount,
			MaxAccesses:    maxAccess,
			ExpiresAt:      expiresAt,
			CreatedAt:      createdAt,
		})
	}
	return items, rows.Err()
}

func (r *SQLiteRepository) GetLinkStats(ctx context.Context, workspaceID, linkID uuid.UUID, recentLimit int) (*domain.LinkStats, error) {
	if workspaceID == uuid.Nil {
		return nil, domain.ErrNotFound
	}
	if recentLimit <= 0 || recentLimit > 200 {
		recentLimit = 50
	}

	var totalClicks int64
	err := r.db.QueryRowContext(ctx, `
		SELECT res.access_count
		FROM resource_links l
		JOIN resources res ON res.id = l.resource_id
		WHERE l.id = ? AND res.workspace_id = ?
	`, linkID.String(), workspaceID.String()).Scan(&totalClicks)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, domain.ErrNotFound
		}
		return nil, err
	}

	stats := &domain.LinkStats{
		LinkID:       linkID,
		TotalClicks:  totalClicks,
		TopReferers:  []domain.CountBucket{},
		ByDevice:     []domain.CountBucket{},
		ByBrowser:    []domain.CountBucket{},
		RecentEvents: []domain.AnalyticsEvent{},
	}

	queryBuckets := func(col string) ([]domain.CountBucket, error) {
		q := fmt.Sprintf(`
			SELECT COALESCE(NULLIF(%s, ''), 'direct') AS k, COUNT(*) AS c
			FROM analytics_events
			WHERE link_id = ?
			GROUP BY k
			ORDER BY c DESC
			LIMIT 10
		`, col)
		rows, err := r.db.QueryContext(ctx, q, linkID.String())
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var out []domain.CountBucket
		for rows.Next() {
			var b domain.CountBucket
			if err := rows.Scan(&b.Key, &b.Count); err != nil {
				return nil, err
			}
			out = append(out, b)
		}
		return out, rows.Err()
	}

	if buckets, err := queryBuckets("referer"); err == nil && len(buckets) > 0 {
		stats.TopReferers = buckets
	}
	if buckets, err := queryBuckets("device"); err == nil && len(buckets) > 0 {
		stats.ByDevice = buckets
	}
	if buckets, err := queryBuckets("browser"); err == nil && len(buckets) > 0 {
		stats.ByBrowser = buckets
	}

	rows, err := r.db.QueryContext(ctx, `
		SELECT id, link_id, resource_id, timestamp, COALESCE(ip, ''), COALESCE(user_agent, ''),
		       COALESCE(referer, ''), COALESCE(country, ''), COALESCE(device, ''), COALESCE(browser, ''), response_time_ms
		FROM analytics_events
		WHERE link_id = ?
		ORDER BY timestamp DESC
		LIMIT ?
	`, linkID.String(), recentLimit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var (
			eid, lid, rid string
			ts            time.Time
			ip, ua, ref, country, device, browser string
			rtms          int64
		)
		if err := rows.Scan(&eid, &lid, &rid, &ts, &ip, &ua, &ref, &country, &device, &browser, &rtms); err != nil {
			return nil, err
		}
		peid, _ := uuid.Parse(eid)
		plid, _ := uuid.Parse(lid)
		prid, _ := uuid.Parse(rid)
		stats.RecentEvents = append(stats.RecentEvents, domain.AnalyticsEvent{
			ID:             peid,
			LinkID:         plid,
			ResourceID:     prid,
			Timestamp:      ts,
			IP:             ip,
			UserAgent:      ua,
			Referer:        ref,
			Country:        country,
			Device:         device,
			Browser:        browser,
			ResponseTimeMs: rtms,
		})
	}

	return stats, rows.Err()
}

func (r *SQLiteRepository) RecordAnalyticsEvents(ctx context.Context, events []domain.AnalyticsEvent) error {
	if len(events) == 0 {
		return nil
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO analytics_events (
			id, link_id, resource_id, timestamp, ip, user_agent, referer, country, device, browser, response_time_ms
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, e := range events {
		_, err := stmt.ExecContext(ctx,
			e.ID.String(), e.LinkID.String(), e.ResourceID.String(), e.Timestamp,
			e.IP, e.UserAgent, e.Referer, e.Country, e.Device, e.Browser, e.ResponseTimeMs,
		)
		if err != nil {
			return err
		}
	}

	return tx.Commit()
}

func (r *SQLiteRepository) CreatePasteLink(ctx context.Context, res *domain.Resource, link *domain.ResourceLink, paste *domain.PasteResource) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Insert resource
	_, err = tx.ExecContext(ctx, `
		INSERT INTO resources (
			id, workspace_id, created_by, type, name, description, status,
			created_at, updated_at, expires_at, max_accesses, access_count, metadata
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`,
		res.ID.String(), res.WorkspaceID.String(), nil, string(res.Type), res.Name, res.Description,
		string(res.Status), res.CreatedAt, res.UpdatedAt, res.ExpiresAt, res.MaxAccesses, res.AccessCount, "{}",
	)
	if err != nil {
		return fmt.Errorf("insert paste resource: %w", err)
	}

	// Insert link
	_, err = tx.ExecContext(ctx, `
		INSERT INTO resource_links (id, resource_id, domain_id, slug, enabled, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, link.ID.String(), link.ResourceID.String(), link.DomainID.String(), link.Slug, link.Enabled, link.CreatedAt)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return domain.ErrAlreadyExists
		}
		return fmt.Errorf("insert paste link: %w", err)
	}

	// Insert paste_resources
	_, err = tx.ExecContext(ctx, `
		INSERT INTO paste_resources (resource_id, content, format, language, line_numbers, raw_enabled)
		VALUES (?, ?, ?, ?, ?, ?)
	`, paste.ResourceID.String(), paste.Content, string(paste.Format), paste.Language, paste.LineNumbers, paste.RawEnabled)
	if err != nil {
		return fmt.Errorf("insert paste details: %w", err)
	}

	return tx.Commit()
}

func (r *SQLiteRepository) ResolvePaste(ctx context.Context, domainID uuid.UUID, slug string) (*ports.ResolvedPaste, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT 
			r.id, r.workspace_id, r.type, r.name, r.status, r.created_at, r.updated_at, r.expires_at, r.revoked_at, r.max_accesses, r.access_count,
			l.id, l.resource_id, l.domain_id, l.slug, l.enabled, l.created_at,
			p.content, p.format, p.language, p.line_numbers, p.raw_enabled
		FROM resource_links l
		JOIN resources r ON r.id = l.resource_id
		JOIN paste_resources p ON p.resource_id = r.id
		WHERE l.domain_id = ? AND l.slug = ? AND l.enabled = TRUE
	`, domainID.String(), slug)

	var (
		rID, rWsID, rType, rStatus string
		rName                      *string
		rCreated, rUpdated         time.Time
		rExpires, rRevoked         *time.Time
		rMax                       *int64
		rAccessCount               int64

		lID, lResID, lDomID, lSlug string
		lEnabled                   bool
		lCreated                   time.Time

		content, format string
		lang            *string
		lineNumbers     bool
		rawEnabled      bool
	)

	err := row.Scan(
		&rID, &rWsID, &rType, &rName, &rStatus, &rCreated, &rUpdated, &rExpires, &rRevoked, &rMax, &rAccessCount,
		&lID, &lResID, &lDomID, &lSlug, &lEnabled, &lCreated,
		&content, &format, &lang, &lineNumbers, &rawEnabled,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, domain.ErrNotFound
		}
		return nil, err
	}

	parsedRID, _ := uuid.Parse(rID)
	parsedRWsID, _ := uuid.Parse(rWsID)
	parsedLID, _ := uuid.Parse(lID)
	parsedLDomID, _ := uuid.Parse(lDomID)

	var nameStr string
	if rName != nil {
		nameStr = *rName
	}
	var langStr string
	if lang != nil {
		langStr = *lang
	}

	res := &domain.Resource{
		ID:          parsedRID,
		WorkspaceID: parsedRWsID,
		Type:        domain.ResourceType(rType),
		Name:        nameStr,
		Status:      domain.ResourceStatus(rStatus),
		CreatedAt:   rCreated,
		UpdatedAt:   rUpdated,
		ExpiresAt:   rExpires,
		RevokedAt:   rRevoked,
		MaxAccesses: rMax,
		AccessCount: rAccessCount,
	}

	link := &domain.ResourceLink{
		ID:         parsedLID,
		ResourceID: parsedRID,
		DomainID:   parsedLDomID,
		Slug:       lSlug,
		Enabled:    lEnabled,
		CreatedAt:  lCreated,
	}

	paste := &domain.PasteResource{
		ResourceID:  parsedRID,
		Content:     content,
		Format:      domain.PasteFormat(format),
		Language:    langStr,
		LineNumbers: lineNumbers,
		RawEnabled:  rawEnabled,
	}

	return &ports.ResolvedPaste{
		Resource: res,
		Link:     link,
		Paste:    paste,
	}, nil
}

func (r *SQLiteRepository) CreateAPIKey(ctx context.Context, key *domain.APIKey) error {
	scopesStr := strings.Join(key.Scopes, ",")
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO api_keys (id, workspace_id, name, key_prefix, key_hash, scopes, expires_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, key.ID.String(), key.WorkspaceID.String(), key.Name, key.KeyPrefix, key.KeyHash, scopesStr, key.ExpiresAt, key.CreatedAt)
	return err
}

func (r *SQLiteRepository) GetAPIKeyByHash(ctx context.Context, keyHash string) (*domain.APIKey, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT id, workspace_id, name, key_prefix, key_hash, scopes, expires_at, last_used_at, created_at, revoked_at
		FROM api_keys
		WHERE key_hash = ?
	`, keyHash)

	var (
		id, wsID, name, prefix, hash, scopes string
		expires, lastUsed, revoked           *time.Time
		created                              time.Time
	)

	if err := row.Scan(&id, &wsID, &name, &prefix, &hash, &scopes, &expires, &lastUsed, &created, &revoked); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, domain.ErrInvalidAPIKey
		}
		return nil, err
	}

	parsedID, _ := uuid.Parse(id)
	parsedWsID, _ := uuid.Parse(wsID)

	var scopeList []string
	if scopes != "" {
		scopeList = strings.Split(scopes, ",")
	}

	return &domain.APIKey{
		ID:          parsedID,
		WorkspaceID: parsedWsID,
		Name:        name,
		KeyPrefix:   prefix,
		KeyHash:     hash,
		Scopes:      scopeList,
		ExpiresAt:   expires,
		LastUsedAt:  lastUsed,
		CreatedAt:   created,
		RevokedAt:   revoked,
	}, nil
}

func (r *SQLiteRepository) ListAPIKeys(ctx context.Context, workspaceID uuid.UUID) ([]domain.APIKey, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, workspace_id, name, key_prefix, scopes, expires_at, last_used_at, created_at, revoked_at
		FROM api_keys
		WHERE workspace_id = ?
		ORDER BY created_at DESC
	`, workspaceID.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var keys []domain.APIKey
	for rows.Next() {
		var id, wsID, name, prefix, scopes string
		var expires, lastUsed, revoked *time.Time
		var created time.Time

		if err := rows.Scan(&id, &wsID, &name, &prefix, &scopes, &expires, &lastUsed, &created, &revoked); err != nil {
			return nil, err
		}

		pid, _ := uuid.Parse(id)
		pwid, _ := uuid.Parse(wsID)

		keys = append(keys, domain.APIKey{
			ID:          pid,
			WorkspaceID: pwid,
			Name:        name,
			KeyPrefix:   prefix,
			Scopes:      strings.Split(scopes, ","),
			ExpiresAt:   expires,
			LastUsedAt:  lastUsed,
			CreatedAt:   created,
			RevokedAt:   revoked,
		})
	}
	return keys, nil
}

func (r *SQLiteRepository) RevokeAPIKey(ctx context.Context, workspaceID, id uuid.UUID) error {
	now := time.Now().UTC()
	_, err := r.db.ExecContext(ctx, `
		UPDATE api_keys SET revoked_at = ?
		WHERE workspace_id = ? AND id = ? AND revoked_at IS NULL
	`, now, workspaceID.String(), id.String())
	return err
}

func (r *SQLiteRepository) RecordAuditEvent(ctx context.Context, event *domain.AuditEvent) error {
	metaJSON, _ := json.Marshal(event.Metadata)
	var actorIDStr *string
	if event.ActorID != nil {
		s := event.ActorID.String()
		actorIDStr = &s
	}
	var resIDStr *string
	if event.ResourceID != nil {
		s := event.ResourceID.String()
		resIDStr = &s
	}

	_, err := r.db.ExecContext(ctx, `
		INSERT INTO audit_events (id, workspace_id, actor_id, actor_type, action, resource_id, ip, user_agent, metadata, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, event.ID.String(), event.WorkspaceID.String(), actorIDStr, event.ActorType, event.Action, resIDStr, event.IP, event.UserAgent, string(metaJSON), event.CreatedAt)
	return err
}

func (r *SQLiteRepository) ListAuditEvents(ctx context.Context, workspaceID uuid.UUID, limit int) ([]domain.AuditEvent, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT
			a.id, a.workspace_id, a.actor_id, a.actor_type,
			COALESCE(u.name, k.name, ''), COALESCE(u.email, ''),
			a.action, a.resource_id, a.ip, a.user_agent, a.metadata, a.created_at
		FROM audit_events a
		LEFT JOIN users u ON u.id = a.actor_id
		LEFT JOIN api_keys k ON k.id = a.actor_id
		WHERE a.workspace_id = ?
		ORDER BY a.created_at DESC
		LIMIT ?
	`, workspaceID.String(), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var events []domain.AuditEvent
	for rows.Next() {
		var id, wsID, actorType, actorName, actorEmail, action, metaStr string
		var actorID, resID, ip, ua *string
		var created time.Time

		if err := rows.Scan(&id, &wsID, &actorID, &actorType, &actorName, &actorEmail, &action, &resID, &ip, &ua, &metaStr, &created); err != nil {
			return nil, err
		}

		pid, _ := uuid.Parse(id)
		pwid, _ := uuid.Parse(wsID)

		var parsedActorID *uuid.UUID
		if actorID != nil {
			u, _ := uuid.Parse(*actorID)
			parsedActorID = &u
		}
		var parsedResID *uuid.UUID
		if resID != nil {
			u, _ := uuid.Parse(*resID)
			parsedResID = &u
		}

		var metaMap map[string]any
		_ = json.Unmarshal([]byte(metaStr), &metaMap)

		var ipStr, uaStr string
		if ip != nil {
			ipStr = *ip
		}
		if ua != nil {
			uaStr = *ua
		}

		events = append(events, domain.AuditEvent{
			ID:          pid,
			WorkspaceID: pwid,
			ActorID:     parsedActorID,
			ActorType:   actorType,
			ActorName:   actorName,
			ActorEmail:  actorEmail,
			Action:      action,
			ResourceID:  parsedResID,
			IP:          ipStr,
			UserAgent:   uaStr,
			Metadata:    metaMap,
			CreatedAt:   created,
		})
	}
	return events, nil
}

func stringsContains(s, substr string) bool {
	return strings.Contains(s, substr)
}

func (r *SQLiteRepository) ListWorkspaceMembers(ctx context.Context, workspaceID uuid.UUID) ([]domain.WorkspaceMemberDetail, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT wm.id, wm.workspace_id, wm.user_id, u.email, u.name, wm.role, wm.created_at
		FROM workspace_members wm
		JOIN users u ON u.id = wm.user_id
		WHERE wm.workspace_id = ?
		ORDER BY wm.created_at ASC
	`, workspaceID.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var members []domain.WorkspaceMemberDetail
	for rows.Next() {
		var id, wsID, userID, email, name, role string
		var created time.Time
		if err := rows.Scan(&id, &wsID, &userID, &email, &name, &role, &created); err != nil {
			return nil, err
		}
		pid, _ := uuid.Parse(id)
		pws, _ := uuid.Parse(wsID)
		puid, _ := uuid.Parse(userID)
		members = append(members, domain.WorkspaceMemberDetail{
			ID:          pid,
			WorkspaceID: pws,
			UserID:      puid,
			Email:       email,
			Name:        name,
			Role:        domain.Role(role),
			CreatedAt:   created,
		})
	}
	return members, rows.Err()
}

func (r *SQLiteRepository) AddWorkspaceMemberByEmail(ctx context.Context, workspaceID uuid.UUID, email string, role domain.Role) (*domain.WorkspaceMemberDetail, error) {
	var userID, name string
	err := r.db.QueryRowContext(ctx, `SELECT id, name FROM users WHERE email = ?`, email).Scan(&userID, &name)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, domain.ErrNotFound
		}
		return nil, err
	}

	id := uuid.New()
	now := time.Now().UTC()
	_, err = r.db.ExecContext(ctx, `
		INSERT INTO workspace_members (id, workspace_id, user_id, role, created_at)
		VALUES (?, ?, ?, ?, ?)
	`, id.String(), workspaceID.String(), userID, string(role), now)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return nil, domain.ErrAlreadyExists
		}
		return nil, err
	}

	puid, _ := uuid.Parse(userID)
	return &domain.WorkspaceMemberDetail{
		ID:          id,
		WorkspaceID: workspaceID,
		UserID:      puid,
		Email:       email,
		Name:        name,
		Role:        role,
		CreatedAt:   now,
	}, nil
}

func (r *SQLiteRepository) UpdateWorkspaceMemberRole(ctx context.Context, workspaceID, memberID uuid.UUID, role domain.Role) error {
	var currentRole string
	err := r.db.QueryRowContext(ctx, `
		SELECT role FROM workspace_members WHERE id = ? AND workspace_id = ?
	`, memberID.String(), workspaceID.String()).Scan(&currentRole)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.ErrNotFound
		}
		return err
	}

	if currentRole == string(domain.RoleOwner) && role != domain.RoleOwner {
		var ownerCount int
		if err := r.db.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM workspace_members WHERE workspace_id = ? AND role = 'owner'
		`, workspaceID.String()).Scan(&ownerCount); err != nil {
			return err
		}
		if ownerCount <= 1 {
			return domain.ErrLastOwner
		}
	}

	_, err = r.db.ExecContext(ctx, `
		UPDATE workspace_members SET role = ? WHERE id = ? AND workspace_id = ?
	`, string(role), memberID.String(), workspaceID.String())
	return err
}

func (r *SQLiteRepository) RemoveWorkspaceMember(ctx context.Context, workspaceID, memberID uuid.UUID) error {
	var currentRole string
	err := r.db.QueryRowContext(ctx, `
		SELECT role FROM workspace_members WHERE id = ? AND workspace_id = ?
	`, memberID.String(), workspaceID.String()).Scan(&currentRole)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.ErrNotFound
		}
		return err
	}

	if currentRole == string(domain.RoleOwner) {
		var ownerCount int
		if err := r.db.QueryRowContext(ctx, `
			SELECT COUNT(*) FROM workspace_members WHERE workspace_id = ? AND role = 'owner'
		`, workspaceID.String()).Scan(&ownerCount); err != nil {
			return err
		}
		if ownerCount <= 1 {
			return domain.ErrLastOwner
		}
	}

	_, err = r.db.ExecContext(ctx, `
		DELETE FROM workspace_members WHERE id = ? AND workspace_id = ?
	`, memberID.String(), workspaceID.String())
	return err
}

func (r *SQLiteRepository) ListDomains(ctx context.Context, workspaceID uuid.UUID) ([]domain.Domain, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, workspace_id, hostname, is_default, created_at
		FROM domains
		WHERE workspace_id = ?
		ORDER BY is_default DESC, created_at ASC
	`, workspaceID.String())
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var domains []domain.Domain
	for rows.Next() {
		var id, wsID, hostname string
		var isDefault bool
		var created time.Time
		if err := rows.Scan(&id, &wsID, &hostname, &isDefault, &created); err != nil {
			return nil, err
		}
		pid, _ := uuid.Parse(id)
		pws, _ := uuid.Parse(wsID)
		domains = append(domains, domain.Domain{
			ID:          pid,
			WorkspaceID: pws,
			Hostname:    hostname,
			IsDefault:   isDefault,
			CreatedAt:   created,
		})
	}
	return domains, rows.Err()
}

func (r *SQLiteRepository) CreateDomain(ctx context.Context, d *domain.Domain) error {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO domains (id, workspace_id, hostname, is_default, created_at)
		VALUES (?, ?, ?, ?, ?)
	`, d.ID.String(), d.WorkspaceID.String(), d.Hostname, d.IsDefault, d.CreatedAt)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return domain.ErrAlreadyExists
		}
		return err
	}
	return nil
}

func (r *SQLiteRepository) DeleteDomain(ctx context.Context, workspaceID, id uuid.UUID) error {
	var isDefault bool
	err := r.db.QueryRowContext(ctx, `
		SELECT is_default FROM domains WHERE id = ? AND workspace_id = ?
	`, id.String(), workspaceID.String()).Scan(&isDefault)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return domain.ErrNotFound
		}
		return err
	}
	if isDefault {
		return domain.ErrDefaultDomain
	}

	_, err = r.db.ExecContext(ctx, `
		DELETE FROM domains WHERE id = ? AND workspace_id = ?
	`, id.String(), workspaceID.String())
	return err
}
