package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"time"
)

// ErrUnauthorized means the gateway rejected the token (expired or
// revoked).
var ErrUnauthorized = errors.New("the gateway rejected the token: run podide login")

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
	Description string `json:"description,omitempty"`
	SSHUser     string `json:"sshUser,omitempty"` // login user of the image; "" if unknown
	Folder      string `json:"folder,omitempty"`  // folder an IDE should open; "" if unset
}

// Workspace is one of the caller's workspaces.
type Workspace struct {
	Name        string    `json:"name"`
	Environment string    `json:"environment"`
	Ready       bool      `json:"ready"`
	Deleting    bool      `json:"deleting,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	Created     time.Time `json:"created"`
	SSHUser     string    `json:"sshUser,omitempty"`
	Folder      string    `json:"folder,omitempty"`
}

// What the gateway sends ends up in terminals, ssh host names and VS
// Code remote URIs: values that do not fit are dropped.
var (
	sshUserRE = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	folderRE  = regexp.MustCompile(`^(/[A-Za-z0-9_][A-Za-z0-9._-]{0,62}){1,16}$|^/$`)
	envNameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
)

func cleanUserFolder(user, folder *string) {
	if !sshUserRE.MatchString(*user) {
		*user = ""
	}
	if !folderRE.MatchString(*folder) {
		*folder = ""
	}
}

func (w *Workspace) clean() bool {
	cleanUserFolder(&w.SSHUser, &w.Folder)
	if !envNameRE.MatchString(w.Environment) {
		w.Environment = ""
	}
	w.Reason = printable(w.Reason)
	return ValidWorkspace(w.Name)
}

// Environments lists what workspaces can be created from.
func (a *API) Environments(ctx context.Context) ([]Environment, error) {
	var in []Environment
	if err := a.do(ctx, http.MethodGet, "/api/v1/environments", nil, &in); err != nil {
		return nil, err
	}
	out := make([]Environment, 0, len(in))
	for _, e := range in {
		if !envNameRE.MatchString(e.Name) {
			continue
		}
		cleanUserFolder(&e.SSHUser, &e.Folder)
		e.Description = printable(e.Description)
		out = append(out, e)
	}
	return out, nil
}

// Workspaces lists the caller's workspaces.
func (a *API) Workspaces(ctx context.Context) ([]Workspace, error) {
	var in []Workspace
	if err := a.do(ctx, http.MethodGet, "/api/v1/workspaces", nil, &in); err != nil {
		return nil, err
	}
	out := make([]Workspace, 0, len(in))
	for _, w := range in {
		if w.clean() {
			out = append(out, w)
		}
	}
	return out, nil
}

// Create creates a workspace; name "" lets the gateway pick one.
func (a *API) Create(ctx context.Context, name, environment string) (*Workspace, error) {
	var out Workspace
	if err := a.do(ctx, http.MethodPost, "/api/v1/workspaces", map[string]string{"name": name, "environment": environment}, &out); err != nil {
		return nil, err
	}
	if !out.clean() {
		return nil, fmt.Errorf("the gateway created a workspace but answered with an invalid name; ask its operator")
	}
	return &out, nil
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
		msg := fmt.Sprintf("%s %s: %s", method, path, printable(resp.Status))
		if json.Unmarshal(data, &e) == nil && e.Error != "" {
			msg = fmt.Sprintf("%s (%d)", printable(e.Error), resp.StatusCode)
		}
		if resp.StatusCode == http.StatusUnauthorized {
			return fmt.Errorf("%w: %s", ErrUnauthorized, msg)
		}
		return errors.New(msg)
	}
	if out == nil || resp.StatusCode == http.StatusNoContent {
		return nil
	}
	return json.Unmarshal(data, out)
}
