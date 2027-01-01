package db

import (
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"strings"
	"testing/fstest"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

// sqlConn wraps *sql.DB and transparently rebinds `?` placeholders to `$1, $2, ...`
// when running against PostgreSQL.
type sqlConn struct {
	raw     *sql.DB
	dialect string
}

func (c *sqlConn) rebind(query string) string {
	if c.dialect != "postgres" {
		return query
	}
	return RebindQuery(query)
}

func (c *sqlConn) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return c.raw.ExecContext(ctx, c.rebind(query), args...)
}

func (c *sqlConn) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return c.raw.QueryContext(ctx, c.rebind(query), args...)
}

func (c *sqlConn) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return c.raw.QueryRowContext(ctx, c.rebind(query), args...)
}

func (c *sqlConn) BeginTx(ctx context.Context, opts *sql.TxOptions) (*sqlTx, error) {
	tx, err := c.raw.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return &sqlTx{raw: tx, dialect: c.dialect}, nil
}

func (c *sqlConn) Close() error {
	return c.raw.Close()
}

type sqlTx struct {
	raw     *sql.Tx
	dialect string
}

func (t *sqlTx) rebind(query string) string {
	if t.dialect != "postgres" {
		return query
	}
	return RebindQuery(query)
}

func (t *sqlTx) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return t.raw.ExecContext(ctx, t.rebind(query), args...)
}

func (t *sqlTx) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return t.raw.QueryContext(ctx, t.rebind(query), args...)
}

func (t *sqlTx) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return t.raw.QueryRowContext(ctx, t.rebind(query), args...)
}

func (t *sqlTx) PrepareContext(ctx context.Context, query string) (*sql.Stmt, error) {
	return t.raw.PrepareContext(ctx, t.rebind(query))
}

func (t *sqlTx) Commit() error {
	return t.raw.Commit()
}

func (t *sqlTx) Rollback() error {
	return t.raw.Rollback()
}

// RebindQuery converts `?` positional placeholders to PostgreSQL `$1, $2, ...`
// while ignoring `?` characters inside single-quoted string literals.
func RebindQuery(query string) string {
	var b strings.Builder
	b.Grow(len(query) + 16)

	inSingleQuote := false
	argNum := 1
	for i := 0; i < len(query); i++ {
		ch := query[i]
		if ch == '\'' {
			inSingleQuote = !inSingleQuote
			b.WriteByte(ch)
			continue
		}
		if ch == '?' && !inSingleQuote {
			fmt.Fprintf(&b, "$%d", argNum)
			argNum++
			continue
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func isUniqueConstraintErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "UNIQUE") ||
		strings.Contains(msg, "duplicate key") ||
		strings.Contains(msg, "23505")
}

// postgresMigrationsFS translates the embedded SQLite DDL (BLOB -> BYTEA)
// into PostgreSQL-compatible migrations so both engines share a single source of truth.
func postgresMigrationsFS() (fs.FS, error) {
	memFS := fstest.MapFS{}
	err := fs.WalkDir(embedMigrations, "migrations", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		raw, err := fs.ReadFile(embedMigrations, path)
		if err != nil {
			return err
		}
		pgSQL := strings.ReplaceAll(string(raw), " BLOB", " BYTEA")
		pgSQL = strings.ReplaceAll(pgSQL, "max_accesses INTEGER", "max_accesses BIGINT")
		pgSQL = strings.ReplaceAll(pgSQL, "access_count INTEGER", "access_count BIGINT")
		pgSQL = strings.ReplaceAll(pgSQL, "size_bytes INTEGER", "size_bytes BIGINT")
		memFS[path] = &fstest.MapFile{Data: []byte(pgSQL)}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return memFS, nil
}

// NewPostgresRepository connects to a PostgreSQL database using pgx and runs embedded migrations.
func NewPostgresRepository(dsn string) (*SQLiteRepository, error) {
	rawDB, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("open postgres: %w", err)
	}
	if err := rawDB.Ping(); err != nil {
		_ = rawDB.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}

	repo := &SQLiteRepository{
		db: &sqlConn{raw: rawDB, dialect: "postgres"},
	}
	if err := repo.Migrate(); err != nil {
		_ = rawDB.Close()
		return nil, fmt.Errorf("migrate postgres: %w", err)
	}
	return repo, nil
}

// NewRepository opens either PostgreSQL (if dsn starts with postgres:// or postgresql://)
// or SQLite for local file / :memory: paths.
func NewRepository(dsn string) (*SQLiteRepository, error) {
	lower := strings.ToLower(strings.TrimSpace(dsn))
	if strings.HasPrefix(lower, "postgres://") || strings.HasPrefix(lower, "postgresql://") {
		return NewPostgresRepository(dsn)
	}
	return NewSQLiteRepository(dsn)
}

func runMigrations(conn *sqlConn) error {
	if conn.dialect == "postgres" {
		pgFS, err := postgresMigrationsFS()
		if err != nil {
			return err
		}
		goose.SetBaseFS(pgFS)
		if err := goose.SetDialect("postgres"); err != nil {
			return err
		}
		return goose.Up(conn.raw, "migrations")
	}

	goose.SetBaseFS(embedMigrations)
	if err := goose.SetDialect("sqlite3"); err != nil {
		return err
	}
	return goose.Up(conn.raw, "migrations")
}
