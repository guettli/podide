package client

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// API calls the gateway's workspace API with the stored token.
type API struct {
	server *url.URL
	token  string
	hc     *http.Client
}

// NewAPI reads the token for server (tokenFile "" means the default file).
func NewAPI(server, tokenFile string) (*API, error) {
	u, err := ParseServer(server)
	if err != nil {
		return nil, err
	}
	if tokenFile == "" {
		if tokenFile, err = TokenFile(u); err != nil {
			return nil, err
		}
	}
	token, err := ReadToken(tokenFile)
	if err != nil {
		return nil, err
	}
	return &API{server: u, token: token, hc: &http.Client{Timeout: 30 * time.Second, CheckRedirect: noRedirects.CheckRedirect}}, nil
}

// Environment is what workspaces can be created from.
type Environment struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// Workspace is one of the caller's workspaces.
type Workspace struct {
	Name        string    `json:"name"`
	Environment string    `json:"environment"`
	Ready       bool      `json:"ready"`
	Deleting    bool      `json:"deleting"`
	Reason      string    `json:"reason"`
	Created     time.Time `json:"created"`
}

// Environments lists what workspaces can be created from.
func (a *API) Environments(ctx context.Context) ([]Environment, error) {
	var out []Environment
	return out, a.do(ctx, http.MethodGet, "/api/v1/environments", nil, &out)
}

// Workspaces lists the caller's workspaces.
func (a *API) Workspaces(ctx context.Context) ([]Workspace, error) {
	var out []Workspace
	return out, a.do(ctx, http.MethodGet, "/api/v1/workspaces", nil, &out)
}

// Create creates a workspace; name "" lets the gateway pick one.
func (a *API) Create(ctx context.Context, name, environment string) (*Workspace, error) {
	var out Workspace
	return &out, a.do(ctx, http.MethodPost, "/api/v1/workspaces", map[string]string{"name": name, "environment": environment}, &out)
}

// Delete deletes one of the caller's workspaces.
func (a *API) Delete(ctx context.Context, name string) error {
	if !ValidWorkspace(name) {
		return fmt.Errorf("invalid workspace name %q", name)
	}
	return a.do(ctx, http.MethodDelete, "/api/v1/workspaces/"+url.PathEscape(name), nil, nil)
}

func (a *API) do(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.server.String()+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &e) == nil && e.Error != "" {
			return fmt.Errorf("%s (%d)", printable(e.Error), resp.StatusCode)
		}
		return fmt.Errorf("%s %s: %s", method, path, printable(resp.Status))
	}
	if out == nil || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	return json.Unmarshal(data, out)
}
