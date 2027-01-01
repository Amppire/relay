-- +goose Up

CREATE TABLE IF NOT EXISTS user_oidc_identities (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    issuer TEXT NOT NULL,
    subject TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL,
    UNIQUE(issuer, subject),
    FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_oidc_identities_user ON user_oidc_identities(user_id);

-- +goose Down
DROP TABLE IF EXISTS user_oidc_identities;
