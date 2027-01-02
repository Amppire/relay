package handlers

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/relay/relay/internal/core/domain"
	"github.com/relay/relay/internal/core/services"
)

func (h *APIHandler) SetWorkspaceService(ws *services.WorkspaceService) {
	h.workspaceService = ws
}

// GET /api/v1/workspace/members
func (h *APIHandler) ListWorkspaceMembers(w http.ResponseWriter, r *http.Request) {
	wsID, _ := principalIdentity(r)
	if wsID == uuid.Nil || h.workspaceService == nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}

	members, err := h.workspaceService.ListMembers(r.Context(), wsID)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	if members == nil {
		members = []domain.WorkspaceMemberDetail{}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"members": members})
}

// POST /api/v1/workspace/members
func (h *APIHandler) AddWorkspaceMember(w http.ResponseWriter, r *http.Request) {
	wsID, actorID := principalIdentity(r)
	if wsID == uuid.Nil || h.workspaceService == nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}

	var req struct {
		Email string      `json:"email"`
		Role  domain.Role `json:"role"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid json body"}`, http.StatusBadRequest)
		return
	}

	member, err := h.workspaceService.AddMember(r.Context(), wsID, req.Email, req.Role, actorID)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case errors.Is(err, domain.ErrValidation):
			w.WriteHeader(http.StatusBadRequest)
		case errors.Is(err, domain.ErrNotFound):
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "no registered user found with that email"})
			return
		case errors.Is(err, domain.ErrAlreadyExists):
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "user is already a member of this workspace"})
			return
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(member)
}

// PATCH /api/v1/workspace/members/{id}
func (h *APIHandler) UpdateWorkspaceMemberRole(w http.ResponseWriter, r *http.Request) {
	wsID, actorID := principalIdentity(r)
	if wsID == uuid.Nil || h.workspaceService == nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}

	memberID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		http.Error(w, `{"error":"invalid member id"}`, http.StatusBadRequest)
		return
	}

	var req struct {
		Role domain.Role `json:"role"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid json body"}`, http.StatusBadRequest)
		return
	}

	if err := h.workspaceService.UpdateMemberRole(r.Context(), wsID, memberID, req.Role, actorID); err != nil {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case errors.Is(err, domain.ErrValidation), errors.Is(err, domain.ErrLastOwner):
			w.WriteHeader(http.StatusBadRequest)
		case errors.Is(err, domain.ErrNotFound):
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"status": "updated"})
}

// DELETE /api/v1/workspace/members/{id}
func (h *APIHandler) RemoveWorkspaceMember(w http.ResponseWriter, r *http.Request) {
	wsID, actorID := principalIdentity(r)
	if wsID == uuid.Nil || h.workspaceService == nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}

	memberID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		http.Error(w, `{"error":"invalid member id"}`, http.StatusBadRequest)
		return
	}

	if err := h.workspaceService.RemoveMember(r.Context(), wsID, memberID, actorID); err != nil {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case errors.Is(err, domain.ErrLastOwner):
			w.WriteHeader(http.StatusBadRequest)
		case errors.Is(err, domain.ErrNotFound):
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// GET /api/v1/domains
func (h *APIHandler) ListDomains(w http.ResponseWriter, r *http.Request) {
	wsID, _ := principalIdentity(r)
	if wsID == uuid.Nil || h.workspaceService == nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}

	domains, err := h.workspaceService.ListDomains(r.Context(), wsID)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}
	if domains == nil {
		domains = []domain.Domain{}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"domains": domains})
}

// POST /api/v1/domains
func (h *APIHandler) CreateDomain(w http.ResponseWriter, r *http.Request) {
	wsID, actorID := principalIdentity(r)
	if wsID == uuid.Nil || h.workspaceService == nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}

	var req struct {
		Hostname string `json:"hostname"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid json body"}`, http.StatusBadRequest)
		return
	}

	d, err := h.workspaceService.AddDomain(r.Context(), wsID, req.Hostname, actorID)
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case errors.Is(err, domain.ErrValidation):
			w.WriteHeader(http.StatusBadRequest)
		case errors.Is(err, domain.ErrAlreadyExists):
			w.WriteHeader(http.StatusConflict)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "domain hostname is already registered"})
			return
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(d)
}

// DELETE /api/v1/domains/{id}
func (h *APIHandler) DeleteDomain(w http.ResponseWriter, r *http.Request) {
	wsID, actorID := principalIdentity(r)
	if wsID == uuid.Nil || h.workspaceService == nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}

	domainID, err := uuid.Parse(chi.URLParam(r, "id"))
	if err != nil {
		http.Error(w, `{"error":"invalid domain id"}`, http.StatusBadRequest)
		return
	}

	if err := h.workspaceService.DeleteDomain(r.Context(), wsID, domainID, actorID); err != nil {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case errors.Is(err, domain.ErrDefaultDomain):
			w.WriteHeader(http.StatusBadRequest)
		case errors.Is(err, domain.ErrNotFound):
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
		return
	}

	w.WriteHeader(http.StatusNoContent)
}
