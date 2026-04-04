package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"

	"github.com/eliminyro/secretctl/internal/store"
)

// --- JSON types ---

type healthResponse struct {
	Status string `json:"status"`
}

type secretResponse struct {
	Name      string            `json:"name"`
	Provider  string            `json:"provider"`
	Path      string            `json:"path"`
	Value     string            `json:"value"`
	Version   int               `json:"version"`
	Meta      map[string]string `json:"meta,omitempty"`
	CreatedAt string            `json:"created_at"`
	UpdatedAt string            `json:"updated_at"`
	RotatedAt *string           `json:"rotated_at,omitempty"`
	ExpiresAt *string           `json:"expires_at,omitempty"`
}

type putSecretRequest struct {
	Provider        string            `json:"provider"`
	Path            string            `json:"path"`
	Value           string            `json:"value"`
	Meta            map[string]string `json:"meta"`
	ExpectedVersion int               `json:"expected_version"`
}

type putSecretResponse struct {
	Version int `json:"version"`
}

type listResponse struct {
	Secrets []secretResponse `json:"secrets"`
}

type versionResponse struct {
	Version   int               `json:"version"`
	Value     string            `json:"value"`
	CreatedAt string            `json:"created_at"`
	Meta      map[string]string `json:"meta,omitempty"`
}

type historyResponse struct {
	History []versionResponse `json:"history"`
}

type errorResponse struct {
	Error string `json:"error"`
}

// --- helpers ---

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, errorResponse{Error: msg})
}

func recordToResponse(rec *store.SecretRecord) secretResponse {
	resp := secretResponse{
		Name:      rec.Name,
		Provider:  rec.Provider,
		Path:      rec.Path,
		Value:     base64.StdEncoding.EncodeToString(rec.Value),
		Version:   rec.Version,
		Meta:      rec.Meta,
		CreatedAt: rec.CreatedAt.Format("2006-01-02T15:04:05Z07:00"),
		UpdatedAt: rec.UpdatedAt.Format("2006-01-02T15:04:05Z07:00"),
	}
	if rec.RotatedAt != nil {
		s := rec.RotatedAt.Format("2006-01-02T15:04:05Z07:00")
		resp.RotatedAt = &s
	}
	if rec.ExpiresAt != nil {
		s := rec.ExpiresAt.Format("2006-01-02T15:04:05Z07:00")
		resp.ExpiresAt = &s
	}
	return resp
}

// --- handlers ---

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, healthResponse{Status: "ok"})
}

func (s *Server) handleGetSecret(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")

	rec, err := s.store.Get(r.Context(), name)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "secret not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, recordToResponse(rec))
}

func (s *Server) handlePutSecret(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")

	var req putSecretRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}

	if req.Provider == "" {
		writeError(w, http.StatusBadRequest, "provider is required")
		return
	}

	rec := &store.SecretRecord{
		Name:     name,
		Provider: req.Provider,
		Path:     req.Path,
		Value:    []byte(req.Value),
		Meta:     req.Meta,
	}

	version, err := s.store.Put(r.Context(), rec, req.ExpectedVersion)
	if err != nil {
		if errors.Is(err, store.ErrConflict) {
			writeError(w, http.StatusConflict, "version conflict")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, putSecretResponse{Version: version})
}

func (s *Server) handleDeleteSecret(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")

	err := s.store.Delete(r.Context(), name)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "secret not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleListSecrets(w http.ResponseWriter, r *http.Request) {
	filter := store.ListFilter{
		Provider: r.URL.Query().Get("provider"),
		Prefix:   r.URL.Query().Get("prefix"),
	}

	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			writeError(w, http.StatusBadRequest, "invalid limit")
			return
		}
		filter.Limit = n
	}
	if v := r.URL.Query().Get("offset"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			writeError(w, http.StatusBadRequest, "invalid offset")
			return
		}
		filter.Offset = n
	}
	if v := r.URL.Query().Get("expired"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid expired param")
			return
		}
		filter.Expired = &b
	}

	recs, err := s.store.List(r.Context(), filter)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	resp := listResponse{Secrets: make([]secretResponse, 0, len(recs))}
	for _, rec := range recs {
		resp.Secrets = append(resp.Secrets, recordToResponse(rec))
	}

	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleSecretHistory(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")

	entries, err := s.store.History(r.Context(), name)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	resp := historyResponse{History: make([]versionResponse, 0, len(entries))}
	for _, e := range entries {
		resp.History = append(resp.History, versionResponse{
			Version:   e.Version,
			Value:     base64.StdEncoding.EncodeToString(e.Value),
			CreatedAt: e.CreatedAt.Format("2006-01-02T15:04:05Z07:00"),
			Meta:      e.Meta,
		})
	}

	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleTouchSecret(w http.ResponseWriter, r *http.Request) {
	name := chi.URLParam(r, "name")

	err := s.store.Touch(r.Context(), name)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeError(w, http.StatusNotFound, "secret not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	w.WriteHeader(http.StatusNoContent)
}
