package handlers_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/relay/relay/internal/core/domain"
	"github.com/relay/relay/internal/core/services"
	"github.com/relay/relay/internal/http/handlers"
	"github.com/relay/relay/internal/http/middleware"
	"github.com/relay/relay/internal/platform/cache"
	"github.com/relay/relay/internal/platform/db"
	"github.com/relay/relay/internal/platform/security"
	"github.com/relay/relay/internal/platform/storage"
)

func TestWorkspaceMembersAndCustomDomains(t *testing.T) {
	dbPath := "test_workspace_mgmt.db"
	_ = os.Remove(dbPath)
	defer os.Remove(dbPath)

	repo, err := db.NewSQLiteRepository(dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer repo.Close()

	policySvc := services.NewPolicyService(repo, nil)
	linkSvc := services.NewLinkService(repo, policySvc, cache.NewMemoryCache(), nil, "http://localhost:8080")
	pasteSvc := services.NewPasteService(repo, "http://localhost:8080")
	secretSvc := services.NewSecretService(repo, "http://localhost:8080")
	authSvc := services.NewAuthService(repo)
	auditSvc := services.NewAuditService(repo)
	store, _ := storage.NewLocalDiskStore("test_data/ws_mgmt")
	defer os.RemoveAll("test_data/ws_mgmt")
	fileSvc := services.NewFileService(repo, store, "http://localhost:8080")
	reqSvc := services.NewRequestService(repo, "http://localhost:8080")
	whSvc := services.NewWebhookDispatcher(repo)
	sessSvc := services.NewSessionService(repo)
	wsSvc := services.NewWorkspaceService(repo)

	authMw := middleware.NewAuthMiddleware(authSvc)
	sessMw := middleware.NewSessionMiddleware(sessSvc)
	h := handlers.NewAPIHandler(linkSvc, pasteSvc, secretSvc, policySvc, fileSvc, reqSvc, whSvc, authSvc, auditSvc, sessSvc)
	h.SetWorkspaceService(wsSvc)

	r := chi.NewRouter()
	r.Use(security.SecurityHeadersMiddleware)
	r.Use(sessMw.LoadSession)
	r.Route("/api/v1", func(r chi.Router) {
		r.Use(authMw.OptionalAuth)
		r.Use(sessMw.CSRFProtection)
		r.Post("/auth/register", h.Register)
		r.With(authMw.RequireScope("workspace:read")).Get("/workspace/members", h.ListWorkspaceMembers)
		r.With(authMw.RequireScope("workspace:write")).Post("/workspace/members", h.AddWorkspaceMember)
		r.With(authMw.RequireScope("workspace:write")).Patch("/workspace/members/{id}", h.UpdateWorkspaceMemberRole)
		r.With(authMw.RequireScope("workspace:write")).Delete("/workspace/members/{id}", h.RemoveWorkspaceMember)
		r.With(authMw.RequireScope("domain:read")).Get("/domains", h.ListDomains)
		r.With(authMw.RequireScope("domain:write")).Post("/domains", h.CreateDomain)
		r.With(authMw.RequireScope("domain:write")).Delete("/domains/{id}", h.DeleteDomain)
	})

	// Register owner (first user)
	reg := func(email, name string) (*http.Cookie, string) {
		b, _ := json.Marshal(services.RegisterRequest{Email: email, Password: "password1234", Name: name})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/register", bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("register %s failed: %d %s", email, rec.Code, rec.Body.String())
		}
		var body struct {
			CSRFToken string `json:"csrf_token"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		for _, c := range rec.Result().Cookies() {
			if c.Name == middleware.SessionCookieName {
				return c, body.CSRFToken
			}
		}
		t.Fatalf("no session cookie for %s", email)
		return nil, ""
	}

	ownerCookie, ownerCSRF := reg("owner@company.com", "Owner User")
	_, _ = reg("teammate@company.com", "Teammate")

	doOwner := func(method, target string, payload any) *httptest.ResponseRecorder {
		var buf *bytes.Reader
		if payload != nil {
			b, _ := json.Marshal(payload)
			buf = bytes.NewReader(b)
		} else {
			buf = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, target, buf)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", ownerCSRF)
		req.AddCookie(ownerCookie)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		return rec
	}

	// 1. List members -> should contain owner
	listRec := doOwner(http.MethodGet, "/api/v1/workspace/members", nil)
	if listRec.Code != http.StatusOK || !strings.Contains(listRec.Body.String(), "owner@company.com") {
		t.Fatalf("list members failed: %d %s", listRec.Code, listRec.Body.String())
	}

	// 2. Add teammate to owner's workspace as editor -> update to admin -> remove
	addRec := doOwner(http.MethodPost, "/api/v1/workspace/members", map[string]string{
		"email": "teammate@company.com",
		"role":  "editor",
	})
	if addRec.Code != http.StatusCreated {
		t.Fatalf("add member failed: %d %s", addRec.Code, addRec.Body.String())
	}
	var added domain.WorkspaceMemberDetail
	_ = json.Unmarshal(addRec.Body.Bytes(), &added)

	patchRec := doOwner(http.MethodPatch, fmt.Sprintf("/api/v1/workspace/members/%s", added.ID), map[string]string{
		"role": "admin",
	})
	if patchRec.Code != http.StatusOK {
		t.Fatalf("update role failed: %d %s", patchRec.Code, patchRec.Body.String())
	}

	delRec := doOwner(http.MethodDelete, fmt.Sprintf("/api/v1/workspace/members/%s", added.ID), nil)
	if delRec.Code != http.StatusNoContent {
		t.Fatalf("remove member failed: %d %s", delRec.Code, delRec.Body.String())
	}

	// 3. Custom Domains: Create -> List -> Delete
	domRec := doOwner(http.MethodPost, "/api/v1/domains", map[string]string{"hostname": "go.company.com"})
	if domRec.Code != http.StatusCreated {
		t.Fatalf("create domain failed: %d %s", domRec.Code, domRec.Body.String())
	}
	var createdDom domain.Domain
	_ = json.Unmarshal(domRec.Body.Bytes(), &createdDom)

	listDomRec := doOwner(http.MethodGet, "/api/v1/domains", nil)
	if listDomRec.Code != http.StatusOK || !strings.Contains(listDomRec.Body.String(), "go.company.com") {
		t.Fatalf("list domains failed: %d %s", listDomRec.Code, listDomRec.Body.String())
	}

	delDomRec := doOwner(http.MethodDelete, fmt.Sprintf("/api/v1/domains/%s", createdDom.ID), nil)
	if delDomRec.Code != http.StatusNoContent {
		t.Fatalf("delete domain failed: %d %s", delDomRec.Code, delDomRec.Body.String())
	}
}
