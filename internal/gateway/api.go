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

// apiError is a failed create or delete: the HTTP status, a message for
// humans and a code for clients.
type apiError struct {
	status    int
	msg, code string
}

var errBackend = &apiError{http.StatusBadGateway, "the cluster did not answer as expected; see the gateway log", "backend-error"}

func (g *Gateway) createWorkspace(w http.ResponseWriter, r *http.Request, p Principal) {
	var req createRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body", "")
		return
	}
	ws, e := g.create(r.Context(), p.Owner, req.Name, req.Environment)
	if e != nil {
		writeError(w, e.status, e.msg, e.code)
		return
	}
	writeJSON(w, http.StatusCreated, toAPI(*ws))
}

// create creates a workspace for owner; an empty name gets a random one.
// The API and the web page share it.
func (g *Gateway) create(ctx context.Context, owner, name, environment string) (*workspace.Workspace, *apiError) {
	generated := name == ""
	if generated {
		name = randomWorkspaceName()
	}
	if !workspace.ValidName(name) {
		return nil, &apiError{http.StatusBadRequest, "a workspace name has 1-40 lowercase letters, digits and single dashes, starts with a letter and ends with a letter or digit", "invalid-name"}
	}
	defer g.createLocks.lock(owner)()
	existing, err := g.cfg.Manager.List(ctx, owner)
	if err != nil {
		slog.ErrorContext(ctx, "list workspaces", "err", err)
		return nil, errBackend
	}
	if len(existing) >= g.cfg.MaxWorkspaces {
		return nil, &apiError{http.StatusConflict, "you have reached the limit of workspaces; delete one first", "too-many-workspaces"}
	}
	ws, err := g.cfg.Manager.Create(ctx, name, environment, owner)
	for attempt := 0; generated && errors.Is(err, workspace.ErrExists) && attempt < 3; attempt++ {
		name = randomWorkspaceName()
		ws, err = g.cfg.Manager.Create(ctx, name, environment, owner)
	}
	switch {
	case errors.Is(err, workspace.ErrUnknownEnvironment):
		return nil, &apiError{http.StatusBadRequest, "unknown environment; see podide environments", "unknown-environment"}
	case errors.Is(err, workspace.ErrEnvironmentUnusable):
		slog.ErrorContext(ctx, "environment misconfigured", "environment", environment, "err", err)
		return nil, &apiError{http.StatusConflict, "environment " + environment + " is not set up for podide; tell the administrator (details in the gateway log)", "environment-unusable"}
	case errors.Is(err, workspace.ErrExists):
		return nil, &apiError{http.StatusConflict, "you already have a workspace named " + name + " (it may still be being deleted)", "name-taken"}
	case err != nil:
		slog.ErrorContext(ctx, "create workspace", "err", err)
		return nil, errBackend
	}
	slog.InfoContext(ctx, "workspace created", "workspace", ws.Name, "environment", ws.Environment, "owner", owner)
	return ws, nil
}

func (g *Gateway) deleteWorkspace(w http.ResponseWriter, r *http.Request, p Principal) {
	if e := g.remove(r.Context(), p.Owner, r.PathValue("name")); e != nil {
		writeError(w, e.status, e.msg, e.code)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// remove deletes owner's workspace name; deleting one that is already
// being deleted succeeds.
func (g *Gateway) remove(ctx context.Context, owner, name string) *apiError {
	ws, err := g.cfg.Manager.Get(ctx, owner, name)
	switch {
	case errors.Is(err, workspace.ErrNotFound), err == nil && ws.Owner != owner:
		return &apiError{http.StatusNotFound, "workspace " + name + " not found", "workspace-not-found"}
	case err != nil:
		slog.ErrorContext(ctx, "get workspace", "err", err)
		return errBackend
	case ws.Deleting:
		return nil
	}
	err = g.cfg.Manager.Delete(ctx, ws)
	switch {
	case errors.Is(err, workspace.ErrChanged):
		return &apiError{http.StatusConflict, "workspace " + name + " was replaced meanwhile; list and try again", "workspace-changed"}
	case err != nil && !errors.Is(err, workspace.ErrNotFound):
		slog.ErrorContext(ctx, "delete workspace", "err", err)
		return errBackend
	}
	slog.InfoContext(ctx, "workspace deleted", "workspace", name, "owner", owner)
	return nil
}
