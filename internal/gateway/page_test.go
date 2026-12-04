package gateway

import (
	"context"
	"errors"
	"html"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/guettli/podide/internal/client"
	"github.com/guettli/podide/internal/workspace"
)

// pageManager is an in-memory Manager for the workspace page.
type pageManager struct {
	mu      sync.Mutex
	list    []workspace.Workspace
	envs    []workspace.Environment
	listErr error
}

func (m *pageManager) Get(_ context.Context, owner, name string) (*workspace.Workspace, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, w := range m.list {
		if w.Owner == owner && w.Name == name {
			return &w, nil
		}
	}
	return nil, workspace.ErrNotFound
}

func (m *pageManager) List(_ context.Context, owner string) ([]workspace.Workspace, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []workspace.Workspace
	for _, w := range m.list {
		if w.Owner == owner {
			out = append(out, w)
		}
	}
	return out, m.listErr
}

func (m *pageManager) Create(_ context.Context, name, env, owner string) (*workspace.Workspace, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if env != "debian" {
		return nil, workspace.ErrUnknownEnvironment
	}
	for _, w := range m.list {
		if w.Owner == owner && w.Name == name {
			return nil, workspace.ErrExists
		}
	}
	w := workspace.Workspace{Name: name, Environment: env, Owner: owner, SSHUser: "vscode", Folder: "/workspaces"}
	m.list = append(m.list, w)
	return &w, nil
}

func (m *pageManager) Delete(_ context.Context, w *workspace.Workspace) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.list {
		if m.list[i].Owner == w.Owner && m.list[i].Name == w.Name {
			m.list[i].Deleting = true
		}
	}
	return nil
}

func (m *pageManager) Environments(context.Context) ([]workspace.Environment, error) {
	return m.envs, nil
}

type pageEnv struct {
	srv     *httptest.Server
	browser *http.Client
	m       *pageManager
}

func newPageEnv(t *testing.T, m *pageManager) *pageEnv {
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
		Auth:          TokenAuth{Store: tokens},
		Workspaces:    fakeWorkspaces{},
		Manager:       m,
		MaxWorkspaces: 3,
		Login:         &LoginConfig{ExternalURL: ext, Identity: idp, SessionKey: key, Tokens: tokens},
	})
	jar, _ := cookiejar.New(nil)
	return &pageEnv{srv: srv, browser: &http.Client{Jar: jar}, m: m}
}

// result is what a test needs of a response; the body is already read
// and closed.
type result struct {
	code int
	url  *url.URL // after redirects
	loc  string   // Location, when redirects are not followed
}

func (e *pageEnv) get(t *testing.T, path string) (result, string) {
	t.Helper()
	resp, err := e.browser.Get(e.srv.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	return result{resp.StatusCode, resp.Request.URL, resp.Header.Get("Location")}, body(t, resp)
}

func (e *pageEnv) post(t *testing.T, path string, form url.Values, origin string) (result, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	resp, err := e.browser.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	return result{resp.StatusCode, resp.Request.URL, resp.Header.Get("Location")}, body(t, resp)
}

func (e *pageEnv) prefix() string {
	u, _ := url.Parse(e.srv.URL)
	return client.AliasPrefix(u)
}

func TestWorkspacesPage(t *testing.T) {
	e := newPageEnv(t, &pageManager{
		list: []workspace.Workspace{
			{Owner: "https://idp#alice", Name: "dev", Environment: "debian", Ready: true, SSHUser: "vscode", Folder: "/workspaces"},
			{Owner: "https://idp#alice", Name: "nouser", Environment: "debian", Ready: true},
			{Owner: "https://idp#alice", Name: "new", Environment: "debian", SSHUser: "vscode", Reason: "<b>pulling</b>: " + strings.Repeat("x", 200)},
			{Owner: "https://idp#alice", Name: "old", Environment: "debian", Deleting: true},
			{Owner: "https://idp#bob", Name: "bobs", Environment: "debian", Ready: true},
		},
		envs: []workspace.Environment{{Name: "debian", Description: "Debian <12>"}},
	})

	// "/" leads through the login back to the workspace page.
	resp, page := e.get(t, "/")
	if resp.url.Path != "/workspaces" || !strings.Contains(page, "Signed in as alice@example.com") {
		t.Fatalf("after login at %s:\n%s", resp.url, page)
	}
	p := e.prefix()
	// html/template writes + as &#43; in attributes; the browser reads +.
	links := html.UnescapeString(page)
	for _, want := range []string{
		`href="vscode://vscode-remote/ssh-remote+vscode@` + p + `--dev/workspaces"`,
		// No folder: the root folder.
		`href="vscode://vscode-remote/ssh-remote+vscode@` + p + `--new/"`,
	} {
		if !strings.Contains(links, want) {
			t.Errorf("page lacks %s:\n%s", want, page)
		}
	}
	for _, want := range []string{
		"ssh vscode@" + p + "--dev",
		"podide login --server " + e.srv.URL,
		"Debian &lt;12&gt;",
		"&lt;b&gt;pulling",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("page lacks %s:\n%s", want, page)
		}
	}
	if !strings.Contains(page, "does not say which user") {
		t.Errorf("no note for a workspace without user:\n%s", page)
	}
	for _, bad := range []string{"--old/", "--nouser/", "bobs", "<b>pulling", strings.Repeat("x", 80), "ZgotmplZ"} {
		if strings.Contains(page, bad) {
			t.Errorf("page contains %q:\n%s", bad, page)
		}
	}
}

func TestWorkspacesPageCreateAndDelete(t *testing.T) {
	e := newPageEnv(t, &pageManager{envs: []workspace.Environment{{Name: "debian"}}})
	_, page := e.get(t, "/workspaces")
	csrf := csrfRE.FindStringSubmatch(page)[1]

	resp, page := e.post(t, "/workspaces", url.Values{"csrf": {csrf}, "environment": {"debian"}, "name": {"mine"}}, e.srv.URL)
	if resp.url.String() != e.srv.URL+"/workspaces?created=mine" || !strings.Contains(page, "Created mine") ||
		!strings.Contains(page, "--mine/workspaces") {
		t.Fatalf("after create at %s:\n%s", resp.url, page)
	}
	// A random name when none is given.
	resp, _ = e.post(t, "/workspaces", url.Values{"csrf": {csrf}, "environment": {"debian"}}, "")
	if !regexp.MustCompile(`created=ws-[a-z0-9]{6}$`).MatchString(resp.url.String()) {
		t.Errorf("random name: %s", resp.url)
	}
	for _, tc := range []struct {
		name string
		form url.Values
	}{
		{"bad name", url.Values{"csrf": {csrf}, "environment": {"debian"}, "name": {"Bad<b>"}}},
		{"unknown env", url.Values{"csrf": {csrf}, "environment": {"nope"}, "name": {"x"}}},
		{"taken", url.Values{"csrf": {csrf}, "environment": {"debian"}, "name": {"mine"}}},
	} {
		resp, page := e.post(t, "/workspaces", tc.form, "")
		if resp.code < 400 || !strings.Contains(page, `class="err"`) || strings.Contains(page, "<b>") ||
			!strings.Contains(page, `name="name" value="`+html.EscapeString(tc.form.Get("name"))+`"`) {
			t.Errorf("%s: %d\n%s", tc.name, resp.code, page)
		}
	}

	// Delete asks first.
	resp, page = e.post(t, "/workspaces/mine/delete", url.Values{"csrf": {csrf}}, "")
	if resp.code != http.StatusOK || !strings.Contains(page, `name="confirm" value="yes"`) {
		t.Fatalf("confirm page %d:\n%s", resp.code, page)
	}
	if w, _ := e.m.Get(context.Background(), "https://idp#alice", "mine"); w.Deleting {
		t.Fatal("deleted without confirmation")
	}
	resp, page = e.post(t, "/workspaces/mine/delete", url.Values{"csrf": {csrf}, "confirm": {"yes"}}, "")
	if resp.url.RawQuery != "deleted=mine" || !strings.Contains(page, "Deleting mine") {
		t.Fatalf("after delete at %s:\n%s", resp.url, page)
	}
	if w, _ := e.m.Get(context.Background(), "https://idp#alice", "mine"); !w.Deleting {
		t.Error("not deleted")
	}
	resp, _ = e.post(t, "/workspaces/nothere/delete", url.Values{"csrf": {csrf}, "confirm": {"yes"}}, "")
	if resp.code != http.StatusNotFound {
		t.Errorf("unknown workspace: %d", resp.code)
	}
}

func TestWorkspacesPageLimit(t *testing.T) {
	e := newPageEnv(t, &pageManager{envs: []workspace.Environment{{Name: "debian"}}})
	_, page := e.get(t, "/workspaces")
	csrf := csrfRE.FindStringSubmatch(page)[1]
	for range 3 {
		e.post(t, "/workspaces", url.Values{"csrf": {csrf}, "environment": {"debian"}}, "")
	}
	resp, page := e.post(t, "/workspaces", url.Values{"csrf": {csrf}, "environment": {"debian"}}, "")
	if resp.code != http.StatusConflict || !strings.Contains(page, "limit") {
		t.Errorf("over the limit: %d\n%s", resp.code, page)
	}
}

func TestWorkspacesPageRefusesForgedForms(t *testing.T) {
	m := &pageManager{
		list: []workspace.Workspace{{Owner: "https://idp#alice", Name: "dev", Environment: "debian"}},
		envs: []workspace.Environment{{Name: "debian"}},
	}
	e := newPageEnv(t, m)
	_, page := e.get(t, "/workspaces")
	csrf := csrfRE.FindStringSubmatch(page)[1]
	for name, tc := range map[string]struct {
		path   string
		form   url.Values
		origin string
	}{
		"create without csrf": {"/workspaces", url.Values{"environment": {"debian"}}, ""},
		"create cross origin": {"/workspaces", url.Values{"csrf": {csrf}, "environment": {"debian"}}, "https://evil.example.com"},
		"delete wrong csrf":   {"/workspaces/dev/delete", url.Values{"csrf": {"x"}, "confirm": {"yes"}}, ""},
		"delete cross origin": {"/workspaces/dev/delete", url.Values{"csrf": {csrf}, "confirm": {"yes"}}, "https://evil.example.com"},
	} {
		resp, _ := e.post(t, tc.path, tc.form, tc.origin)
		if resp.code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, resp.code)
		}
	}
	if l, _ := m.List(context.Background(), "https://idp#alice"); len(l) != 1 || l[0].Deleting {
		t.Errorf("workspaces changed: %+v", l)
	}
	// Without a session a post goes to the login, not to the manager.
	jar, _ := cookiejar.New(nil)
	other := &pageEnv{srv: e.srv, browser: &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}}
	resp, _ := other.post(t, "/workspaces/dev/delete", url.Values{"confirm": {"yes"}}, "")
	if resp.code != http.StatusFound || !strings.HasPrefix(resp.loc, "/auth/login") {
		t.Errorf("no session: %d %s", resp.code, resp.loc)
	}
}

func TestWorkspacesPageListError(t *testing.T) {
	e := newPageEnv(t, &pageManager{listErr: errors.New("etcd is down")})
	resp, page := e.get(t, "/workspaces")
	if resp.code != http.StatusBadGateway || strings.Contains(page, "etcd") {
		t.Fatalf("%d\n%s", resp.code, page)
	}
}

func TestLoginIgnoresUnknownNext(t *testing.T) {
	e := newPageEnv(t, &pageManager{})
	resp, _ := e.get(t, "/auth/login?next="+url.QueryEscape("https://evil.example.com/"))
	if resp.url.String() != e.srv.URL+"/cli-login" {
		t.Fatalf("ended at %s", resp.url)
	}
}

func TestNoWorkspacesPageWithoutManager(t *testing.T) {
	le := newLoginEnv(t)
	e := &pageEnv{srv: le.srv, browser: le.browser}
	resp, _ := e.get(t, "/")
	if resp.url.Path != "/cli-login" {
		t.Fatalf("ended at %s", resp.url)
	}
	if resp, _ = e.get(t, "/workspaces"); resp.code != http.StatusNotFound {
		t.Fatalf("/workspaces = %d", resp.code)
	}
}
