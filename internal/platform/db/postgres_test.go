package db

import (
	"io/fs"
	"strings"
	"testing"
)

func TestRebindQuery(t *testing.T) {
	in := `SELECT id FROM users WHERE email = ? AND status = 'active?yes' AND org_id = ?`
	want := `SELECT id FROM users WHERE email = $1 AND status = 'active?yes' AND org_id = $2`
	if got := RebindQuery(in); got != want {
		t.Fatalf("RebindQuery mismatch:\ngot:  %s\nwant: %s", got, want)
	}
}

func TestPostgresMigrationsTransform(t *testing.T) {
	pgFS, err := postgresMigrationsFS()
	if err != nil {
		t.Fatalf("postgresMigrationsFS: %v", err)
	}

	raw, err := fs.ReadFile(pgFS, "migrations/00003_secret_resources.sql")
	if err != nil {
		t.Fatalf("read transformed migration: %v", err)
	}
	sqlText := string(raw)
	if strings.Contains(sqlText, " BLOB") {
		t.Fatalf("expected BLOB to be converted to BYTEA for postgres:\n%s", sqlText)
	}
	if !strings.Contains(sqlText, " BYTEA") {
		t.Fatalf("expected BYTEA column definitions in postgres migration")
	}

	rawInit, err := fs.ReadFile(pgFS, "migrations/00001_initial_schema.sql")
	if err != nil {
		t.Fatalf("read initial migration: %v", err)
	}
	initSQL := string(rawInit)
	if !strings.Contains(initSQL, "max_accesses BIGINT") || !strings.Contains(initSQL, "access_count BIGINT") {
		t.Fatalf("expected max_accesses and access_count to use BIGINT in postgres migration")
	}
}
