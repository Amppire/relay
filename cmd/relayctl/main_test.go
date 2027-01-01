package main

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/relay/relay/internal/core/services"
	"github.com/relay/relay/internal/platform/db"
)

func TestValidateAuthenticatedEndpoint(t *testing.T) {
	t.Setenv("RELAY_ALLOW_INSECURE_HTTP", "")

	cases := []struct {
		name      string
		rawURL    string
		optIn     bool
		wantError bool
	}{
		{name: "https remote", rawURL: "https://relay.example.com/api/v1/api-keys", optIn: false, wantError: false},
		{name: "http localhost", rawURL: "http://localhost:8080/api/v1/api-keys", optIn: false, wantError: false},
		{name: "http ipv4 loopback", rawURL: "http://127.0.0.1:8080/api/v1/api-keys", optIn: false, wantError: false},
		{name: "http ipv6 loopback", rawURL: "http://[::1]:8080/api/v1/api-keys", optIn: false, wantError: false},
		{name: "http remote rejected by default", rawURL: "http://relay.example.com/api/v1/api-keys", optIn: false, wantError: true},
		{name: "http remote allowed with explicit opt-in", rawURL: "http://relay.example.com/api/v1/api-keys", optIn: true, wantError: false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidateAuthenticatedEndpoint(tc.rawURL, tc.optIn)
			if tc.wantError && err == nil {
				t.Fatalf("expected error for %s, got nil", tc.rawURL)
			}
			if !tc.wantError && err != nil {
				t.Fatalf("expected no error for %s, got %v", tc.rawURL, err)
			}
		})
	}

	t.Setenv("RELAY_ALLOW_INSECURE_HTTP", "true")
	if err := ValidateAuthenticatedEndpoint("http://relay.example.com/api/v1/api-keys", false); err != nil {
		t.Fatalf("expected RELAY_ALLOW_INSECURE_HTTP=true to allow remote http, got %v", err)
	}
}

func TestAuthenticatedClientRejectsHTTPDowngradeRedirect(t *testing.T) {
	client := NewAuthenticatedHTTPClient(true)

	prevURL, _ := url.Parse("https://relay.example.com/api/v1/api-keys")
	nextURL, _ := url.Parse("http://relay.example.com/api/v1/api-keys")

	prevReq := &http.Request{URL: prevURL, Header: http.Header{"Authorization": []string{"Bearer rly_live_secret"}}}
	nextReq := &http.Request{URL: nextURL, Header: http.Header{"Authorization": []string{"Bearer rly_live_secret"}}}

	err := client.CheckRedirect(nextReq, []*http.Request{prevReq})
	if err == nil {
		t.Fatalf("expected error on HTTPS-to-HTTP redirect downgrade, got nil")
	}
}

func TestBootstrapDefaultWorkspaceKey(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "bootstrap_test.db")
	defer os.Remove(dbPath)

	ctx := context.Background()
	created, err := bootstrapDefaultWorkspaceKey(ctx, dbPath, "operator-recovery", []string{"*"})
	if err != nil {
		t.Fatalf("bootstrapDefaultWorkspaceKey failed: %v", err)
	}
	if created.Token == "" {
		t.Fatalf("expected non-empty bootstrapped token")
	}

	repo, err := db.NewSQLiteRepository(dbPath)
	if err != nil {
		t.Fatalf("failed to reopen db: %v", err)
	}
	defer repo.Close()

	defaultWS, _, err := repo.GetOrCreateDefaultWorkspace(ctx)
	if err != nil {
		t.Fatalf("failed to resolve default workspace: %v", err)
	}

	authSvc := services.NewAuthService(repo)
	key, err := authSvc.Authenticate(ctx, created.Token)
	if err != nil {
		t.Fatalf("expected bootstrapped token to authenticate, got %v", err)
	}
	if key.WorkspaceID != defaultWS.ID {
		t.Fatalf("expected bootstrapped key workspace %s, got %s", defaultWS.ID, key.WorkspaceID)
	}
	if !key.HasScope("audit:read") || !key.HasScope("api_key:write") {
		t.Fatalf("expected wildcard scopes on bootstrapped key, got %v", key.Scopes)
	}
}
