package gateway

import (
	"context"
	"errors"
	"html"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/guettli/podide/internal/workspace"
)

// pageManager is a Manager for the workspace page; only List and
// Environments are used.
type pageManager struct {
	list    map[string][]workspace.Workspace // by owner
	envs    []workspace.Environment
	listErr error
}

func (m *pageManager) Get(context.Context, string, string) (*workspace.Workspace, error) {
	return nil, workspace.ErrNotFound
}

func (m *pageManager) List(_ context.Context, owner string) ([]workspace.Workspace, error) {
	return m.list[owner], m.listErr
}

func (m *pageManager) Create(context.Context, string, string, string) (*workspace.Workspace, error) {
	return nil, errors.New("not here")
}

func (m *pageManager) Delete(context.Context, *workspace.Workspace) error {
	return errors.New("not here")
}

func (m *pageManager) Environments(context.Context) ([]workspace.Environment, error) {
	return m.envs, nil
}

func newPageEnv(t *testing.T, m Manager) (*httptest.Server, *http.Client) {
	t.Helper()
	idp := &fakeIdP{who: Principal{Owner: "https://idp#alice", Name: "alice@example.com"}}
	tokens := &MemoryTokenStore{}
	var g *Gateway
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { g.ServeHTTP(w, r) }))
	t.Cleanup(srv.Close)
	ext, _ := url.Parse(srv.URL)
	idp.callback = srv.URL + "/auth/callback"
	key, _ := NewSessionKey()
	g = New(Config{
		Auth:       TokenAuth{Store: tokens},
		Workspaces: fakeWorkspaces{},
		Manager:    m,
		Login:      &LoginConfig{ExternalURL: ext, Identity: idp, SessionKey: key, Tokens: tokens},
	})
	jar, _ := cookiejar.New(nil)
	return srv, &http.Client{Jar: jar}
}

func TestWorkspacesPage(t *testing.T) {
	m := &pageManager{
		list: map[string][]workspace.Workspace{
			"https://idp#alice": {
				{Name: "dev", Environment: "go", Ready: true},
				{Name: "new", Environment: "go", Reason: "<b>pulling</b>: " + strings.Repeat("x", 200)},
				{Name: "old", Environment: "go", Deleting: true},
			},
			"https://idp#bob": {{Name: "bobs", Environment: "go", Ready: true}},
		},
		envs: []workspace.Environment{{Name: "go", Description: "Go 1.26"}},
	}
	srv, browser := newPageEnv(t, m)

	// "/" leads through the login back to the workspace page.
	resp, err := browser.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	page := body(t, resp)
	if resp.Request.URL.Path != "/workspaces" || !strings.Contains(page, "Signed in as alice@example.com") {
		t.Fatalf("after login at %s:\n%s", resp.Request.URL, page)
	}
	q := url.Values{"server": {srv.URL}, "workspace": {"dev"}}
	if want := `href="vscode://podide.podide/open?` + html.EscapeString(q.Encode()) + `"`; !strings.Contains(page, want) {
		t.Errorf("no open link %s in:\n%s", want, page)
	}
	q = url.Values{"server": {srv.URL}, "environment": {"go"}}
	if want := `href="vscode://podide.podide/open?` + html.EscapeString(q.Encode()) + `"`; !strings.Contains(page, want) {
		t.Errorf("no create link %s in:\n%s", want, page)
	}
	if strings.Contains(page, "workspace=old") || !strings.Contains(page, "deleting") {
		t.Errorf("a deleting workspace has an open link or no status:\n%s", page)
	}
	if strings.Contains(page, "<b>pulling") || !strings.Contains(page, "&lt;b&gt;pulling") {
		t.Errorf("reason not escaped:\n%s", page)
	}
	if strings.Contains(page, strings.Repeat("x", 80)) {
		t.Errorf("long reason not shortened:\n%s", page)
	}
	if strings.Contains(page, "bobs") {
		t.Errorf("another owner's workspace shown:\n%s", page)
	}
	if strings.Contains(page, "ZgotmplZ") {
		t.Errorf("template dropped a link:\n%s", page)
	}
}

func TestWorkspacesPageListError(t *testing.T) {
	srv, browser := newPageEnv(t, &pageManager{listErr: errors.New("etcd is down")})
	resp, err := browser.Get(srv.URL + "/workspaces")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	page := body(t, resp)
	if resp.StatusCode != http.StatusBadGateway || strings.Contains(page, "etcd") {
		t.Fatalf("%d\n%s", resp.StatusCode, page)
	}
}

func TestLoginIgnoresUnknownNext(t *testing.T) {
	srv, browser := newPageEnv(t, &pageManager{})
	resp, err := browser.Get(srv.URL + "/auth/login?next=" + url.QueryEscape("https://evil.example.com/"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	_ = body(t, resp)
	if resp.Request.URL.String() != srv.URL+"/cli-login" {
		t.Fatalf("ended at %s", resp.Request.URL)
	}
}

func TestNoWorkspacesPageWithoutManager(t *testing.T) {
	e := newLoginEnv(t)
	resp, err := e.browser.Get(e.srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	_ = body(t, resp)
	if resp.Request.URL.Path != "/cli-login" {
		t.Fatalf("ended at %s", resp.Request.URL)
	}
	resp, err = e.browser.Get(e.srv.URL + "/workspaces")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	_ = body(t, resp)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("/workspaces = %d", resp.StatusCode)
	}
}
