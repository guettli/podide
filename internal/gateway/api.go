package gateway

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/guettli/podide/internal/workspace"
)

// Manager creates, lists and deletes workspaces.
type Manager interface {
	Get(ctx context.Context, owner, name string) (*workspace.Workspace, error)
	List(ctx context.Context, owner string) ([]workspace.Workspace, error)
	Create(ctx context.Context, name, environment, owner string) (*workspace.Workspace, error)
	Delete(ctx context.Context, w *workspace.Workspace) error
	Environments(ctx context.Context) ([]workspace.Environment, error)
}

// DefaultMaxWorkspaces is how many workspaces one owner may have.
const DefaultMaxWorkspaces = 5

// ownerLocks serialises one owner's creates, so parallel requests cannot
// all pass the limit check. (One gateway replica; see PLAN.)
type ownerLocks struct{ m sync.Map }

func (l *ownerLocks) lock(owner string) func() {
	mu, _ := l.m.LoadOrStore(owner, &sync.Mutex{})
	mu.(*sync.Mutex).Lock()
	return mu.(*sync.Mutex).Unlock
}

func randomWorkspaceName() string {
	const alphabet = "abcdefghijkmnpqrstuvwxyz23456789"
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	for i := range b {
		b[i] = alphabet[int(b[i])%len(alphabet)]
	}
	return "ws-" + string(b)
}

type apiWorkspace struct {
	Name        string    `json:"name"`
	Environment string    `json:"environment"`
	Ready       bool      `json:"ready"`
	Deleting    bool      `json:"deleting,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	Created     time.Time `json:"created"`
	SSHUser     string    `json:"sshUser,omitempty"`
	Folder      string    `json:"folder,omitempty"`
}

func toAPI(w workspace.Workspace) apiWorkspace {
	return apiWorkspace{
		Name: w.Name, Environment: w.Environment, Ready: w.Ready, Deleting: w.Deleting, Reason: w.Reason, Created: w.Created,
		SSHUser: w.SSHUser, Folder: w.Folder,
	}
}

type apiEnvironment struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	SSHUser     string `json:"sshUser,omitempty"`
	Folder      string `json:"folder,omitempty"`
}

func (g *Gateway) registerAPI() {
	g.mux.HandleFunc("GET /api/v1/environments", g.authed(g.listEnvironments))
	g.mux.HandleFunc("GET /api/v1/workspaces", g.authed(g.listWorkspaces))
	g.mux.HandleFunc("POST /api/v1/workspaces", g.authed(g.createWorkspace))
	g.mux.HandleFunc("DELETE /api/v1/workspaces/{name}", g.authed(g.deleteWorkspace))
}

// authed runs h for requests with a valid bearer token.
func (g *Gateway) authed(h func(http.ResponseWriter, *http.Request, Principal)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if p, ok := g.authenticate(w, r); ok {
			h(w, r, p)
		}
	}
}

func (g *Gateway) backendError(w http.ResponseWriter, r *http.Request, what string, err error) {
	slog.ErrorContext(r.Context(), what, "err", err)
	writeError(w, http.StatusBadGateway, "the cluster did not answer as expected; see the gateway log", "backend-error")
}

func (g *Gateway) listEnvironments(w http.ResponseWriter, r *http.Request, _ Principal) {
	envs, err := g.cfg.Manager.Environments(r.Context())
	if err != nil {
		g.backendError(w, r, "list environments", err)
		return
	}
	out := make([]apiEnvironment, 0, len(envs))
	for _, e := range envs {
		out = append(out, apiEnvironment(e))
	}
	writeJSON(w, http.StatusOK, out)
}

func (g *Gateway) listWorkspaces(w http.ResponseWriter, r *http.Request, p Principal) {
	list, err := g.cfg.Manager.List(r.Context(), p.Owner)
	if err != nil {
		g.backendError(w, r, "list workspaces", err)
		return
	}
	out := make([]apiWorkspace, 0, len(list))
	for _, ws := range list {
		out = append(out, toAPI(ws))
	}
	writeJSON(w, http.StatusOK, out)
}

type createRequest struct {
	Name        string `json:"name"` // "" means a generated name
	Environment string `json:"environment"`
}

func (g *Gateway) createWorkspace(w http.ResponseWriter, r *http.Request, p Principal) {
	var req createRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body", "")
		return
	}
	generated := req.Name == ""
	if generated {
		req.Name = randomWorkspaceName()
	}
	if !workspace.ValidName(req.Name) {
		writeError(w, http.StatusBadRequest, "a workspace name has 1-40 lowercase letters, digits and single dashes, starts with a letter and ends with a letter or digit", "invalid-name")
		return
	}
	defer g.createLocks.lock(p.Owner)()
	existing, err := g.cfg.Manager.List(r.Context(), p.Owner)
	if err != nil {
		g.backendError(w, r, "list workspaces", err)
		return
	}
	if len(existing) >= g.cfg.MaxWorkspaces {
		writeError(w, http.StatusConflict, "you have reached the limit of workspaces; delete one first", "too-many-workspaces")
		return
	}
	ws, err := g.cfg.Manager.Create(r.Context(), req.Name, req.Environment, p.Owner)
	for attempt := 0; generated && errors.Is(err, workspace.ErrExists) && attempt < 3; attempt++ {
		req.Name = randomWorkspaceName()
		ws, err = g.cfg.Manager.Create(r.Context(), req.Name, req.Environment, p.Owner)
	}
	switch {
	case errors.Is(err, workspace.ErrUnknownEnvironment):
		writeError(w, http.StatusBadRequest, "unknown environment; see podide environments", "unknown-environment")
		return
	case errors.Is(err, workspace.ErrEnvironmentUnusable):
		slog.ErrorContext(r.Context(), "environment misconfigured", "environment", req.Environment, "err", err)
		writeError(w, http.StatusConflict, "environment "+req.Environment+" is not set up for podide; tell the administrator (details in the gateway log)", "environment-unusable")
		return
	case errors.Is(err, workspace.ErrExists):
		writeError(w, http.StatusConflict, "you already have a workspace named "+req.Name+" (it may still be being deleted)", "name-taken")
		return
	case err != nil:
		g.backendError(w, r, "create workspace", err)
		return
	}
	slog.InfoContext(r.Context(), "workspace created", "workspace", ws.Name, "environment", ws.Environment, "owner", p.Owner)
	writeJSON(w, http.StatusCreated, toAPI(*ws))
}

func (g *Gateway) deleteWorkspace(w http.ResponseWriter, r *http.Request, p Principal) {
	name := r.PathValue("name")
	ws, err := g.cfg.Manager.Get(r.Context(), p.Owner, name)
	switch {
	case errors.Is(err, workspace.ErrNotFound), err == nil && ws.Owner != p.Owner:
		writeError(w, http.StatusNotFound, "workspace "+name+" not found", "workspace-not-found")
		return
	case err != nil:
		g.backendError(w, r, "get workspace", err)
		return
	case ws.Deleting:
		w.WriteHeader(http.StatusNoContent)
		return
	}
	err = g.cfg.Manager.Delete(r.Context(), ws)
	switch {
	case errors.Is(err, workspace.ErrChanged):
		writeError(w, http.StatusConflict, "workspace "+name+" was replaced meanwhile; list and try again", "workspace-changed")
		return
	case err != nil && !errors.Is(err, workspace.ErrNotFound):
		g.backendError(w, r, "delete workspace", err)
		return
	}
	slog.InfoContext(r.Context(), "workspace deleted", "workspace", name, "owner", p.Owner)
	w.WriteHeader(http.StatusNoContent)
}
