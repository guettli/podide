package gateway

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/guettli/podide/internal/client"
)

func newRequestWithToken(token string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	return r
}

// fakeIdP sends the browser straight back to the callback.
type fakeIdP struct {
	callback string
	who      Principal
}

func (f *fakeIdP) AuthCodeURL(state, nonce, verifier string) string {
	return f.callback + "?state=" + url.QueryEscape(state) + "&code=" + url.QueryEscape("code-"+nonce+"-"+verifier)
}

func (f *fakeIdP) Exchange(_ context.Context, code, verifier, nonce string) (Principal, error) {
	if code != "code-"+nonce+"-"+verifier {
		return Principal{}, fmt.Errorf("bad code %q", code)
	}
	return f.who, nil
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type loginEnv struct {
	web     *web
	srv     *httptest.Server
	tokens  *MemoryTokenStore
	browser *http.Client
}

func newLoginEnv(t *testing.T) *loginEnv {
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
		Login:      &LoginConfig{ExternalURL: ext, Identity: idp, SessionKey: key, Tokens: tokens},
	})
	jar, _ := cookiejar.New(nil)
	return &loginEnv{web: g.web, srv: srv, tokens: tokens, browser: &http.Client{Jar: jar}}
}

var (
	codeRE = regexp.MustCompile(`enter the code: ([A-Z]{4}-[A-Z]{4})`)
	csrfRE = regexp.MustCompile(`name="csrf" value="([^"]+)"`)
)

func body(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

// startLogin runs client.Login in the background and returns its user code.
func (e *loginEnv) startLogin(t *testing.T) (string, chan error, string) {
	t.Helper()
	out := &syncBuffer{}
	tokenFile := t.TempDir() + "/token"
	done := make(chan error, 1)
	go func() {
		_, err := client.Login(context.Background(), out, client.LoginOptions{
			Server: e.srv.URL, TokenFile: tokenFile, Client: "laptop",
			Sleep: func(context.Context, time.Duration) { time.Sleep(10 * time.Millisecond) },
		})
		done <- err
	}()
	for range 500 {
		if m := codeRE.FindStringSubmatch(out.String()); m != nil {
			return m[1], done, tokenFile
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("no code in output: %q", out.String())
	return "", nil, ""
}

// signIn opens the approval page, which goes through the fake IdP, and
// returns the page's CSRF token.
func (e *loginEnv) signIn(t *testing.T) string {
	t.Helper()
	resp, err := e.browser.Get(e.srv.URL + "/cli-login")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	page := body(t, resp)
	if resp.Request.URL.Path != "/cli-login" || !strings.Contains(page, "Signed in as alice@example.com") {
		t.Fatalf("after login at %s:\n%s", resp.Request.URL, page)
	}
	m := csrfRE.FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no csrf in page:\n%s", page)
	}
	return m[1]
}

func (e *loginEnv) post(t *testing.T, form url.Values, origin string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/cli-login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	resp, err := e.browser.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	return resp.StatusCode, body(t, resp)
}

func TestDeviceLoginApprove(t *testing.T) {
	e := newLoginEnv(t)
	code, done, tokenFile := e.startLogin(t)
	csrf := e.signIn(t)

	// Typed in lower case, without the dash: still found.
	status, page := e.post(t, url.Values{"code": {strings.ToLower(strings.ReplaceAll(code, "-", ""))}, "csrf": {csrf}}, e.srv.URL)
	if status != http.StatusOK || !strings.Contains(page, "laptop") || !strings.Contains(page, `value="approve"`) {
		t.Fatalf("confirm page (%d):\n%s", status, page)
	}
	status, page = e.post(t, url.Values{"code": {code}, "csrf": {csrf}, "action": {"approve"}}, e.srv.URL)
	if status != http.StatusOK || !strings.Contains(page, "Approved") {
		t.Fatalf("approve (%d):\n%s", status, page)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	token, err := client.ReadToken(tokenFile)
	if err != nil {
		t.Fatal(err)
	}
	p, err := TokenAuth{Store: e.tokens}.Authenticate(newRequestWithToken(token))
	if err != nil || p.Owner != "https://idp#alice" {
		t.Fatalf("issued token: %+v %v", p, err)
	}
	// The code is used up.
	_, page = e.post(t, url.Values{"code": {code}, "csrf": {csrf}, "action": {"approve"}}, e.srv.URL)
	if !strings.Contains(page, "already used code") {
		t.Errorf("second approval:\n%s", page)
	}
}

func TestDeviceLoginDeny(t *testing.T) {
	e := newLoginEnv(t)
	code, done, _ := e.startLogin(t)
	csrf := e.signIn(t)
	e.post(t, url.Values{"code": {code}, "csrf": {csrf}, "action": {"deny"}}, "")
	if err := <-done; err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("err = %v", err)
	}
}

func TestDeviceLoginRefusesForgedForms(t *testing.T) {
	e := newLoginEnv(t)
	code, _, _ := e.startLogin(t)
	csrf := e.signIn(t)
	for name, tc := range map[string]struct {
		form   url.Values
		origin string
	}{
		"no csrf":      {url.Values{"code": {code}, "action": {"approve"}}, ""},
		"wrong csrf":   {url.Values{"code": {code}, "csrf": {"x"}, "action": {"approve"}}, ""},
		"cross origin": {url.Values{"code": {code}, "csrf": {csrf}, "action": {"approve"}}, "https://evil.example.com"},
	} {
		status, page := e.post(t, tc.form, tc.origin)
		if status != http.StatusBadRequest || strings.Contains(page, "Approved") {
			t.Errorf("%s: %d\n%s", name, status, page)
		}
	}
}

func TestCallbackRejectsWrongState(t *testing.T) {
	e := newLoginEnv(t)
	resp, err := e.browser.Get(e.srv.URL + "/auth/login")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	_ = body(t, resp)
	// A callback with a state the flow cookie does not know.
	jar, _ := cookiejar.New(nil)
	other := &http.Client{Jar: jar}
	resp, err = other.Get(e.srv.URL + "/auth/callback?state=x&code=y")
	if err != nil {
		t.Fatal(err)
	}
	if page := body(t, resp); resp.StatusCode != http.StatusBadRequest || strings.Contains(page, "Signed in") {
		t.Fatalf("%d\n%s", resp.StatusCode, page)
	}
}

func TestPagesForbidFraming(t *testing.T) {
	e := newLoginEnv(t)
	resp, err := e.browser.Get(e.srv.URL + "/cli-login")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	_ = body(t, resp)
	if !strings.Contains(resp.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Errorf("CSP = %q", resp.Header.Get("Content-Security-Policy"))
	}
}

func TestPollHandsOutTokenOnce(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	dl := newDeviceLogins(func() time.Time { return now })
	d, err := dl.start("laptop", "192.0.2.1", "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	if got := dl.poll(d.deviceCode); got.Status != "pending" {
		t.Fatalf("poll = %+v", got)
	}
	if dl.reserve(d.userCode) == nil {
		t.Fatal("reserve failed")
	}
	if dl.reserve(d.userCode) != nil {
		t.Fatal("reserved twice")
	}
	if got := dl.poll(d.deviceCode); got.Status != "pending" {
		t.Fatalf("poll while approving = %+v", got)
	}
	if !dl.approve(d.userCode, Principal{Owner: "o"}, "tok") {
		t.Fatal("approve failed")
	}
	if dl.deny(d.userCode) {
		t.Fatal("denied after approval")
	}
	if got := dl.poll(d.deviceCode); got.Status != "approved" || got.Token != "tok" {
		t.Fatalf("poll = %+v", got)
	}
	if got := dl.poll(d.deviceCode); got.Status != "expired" || got.Token != "" {
		t.Fatalf("second poll = %+v", got)
	}
	d2, _ := dl.start("laptop", "192.0.2.1", "192.0.2.1")
	now = now.Add(deviceTTL)
	if got := dl.poll(d2.deviceCode); got.Status != "expired" {
		t.Fatalf("expired poll = %+v", got)
	}
	if dl.reserve(d2.userCode) != nil {
		t.Fatal("expired code reserved")
	}
}

func TestStartLimitPerAddress(t *testing.T) {
	dl := newDeviceLogins(time.Now)
	for i := range maxPendingPerIP {
		if _, err := dl.start("c", "192.0.2.1", "192.0.2.1"); err != nil {
			t.Fatalf("start %d: %v", i, err)
		}
	}
	if _, err := dl.start("c", "192.0.2.1", "192.0.2.1"); !errors.Is(err, errTooManyLogins) {
		t.Fatalf("over the limit: %v", err)
	}
	if _, err := dl.start("c", "192.0.2.2", "192.0.2.2"); err != nil {
		t.Fatalf("another address is blocked: %v", err)
	}
}

func TestApprovalLimit(t *testing.T) {
	e := newLoginEnv(t)
	e.web.approvals.limit = 1
	code, done, _ := e.startLogin(t)
	csrf := e.signIn(t)
	if _, page := e.post(t, url.Values{"code": {code}, "csrf": {csrf}, "action": {"approve"}}, ""); !strings.Contains(page, "Approved") {
		t.Fatalf("first approval:\n%s", page)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	code2, _, _ := e.startLogin(t)
	status, _ := e.post(t, url.Values{"code": {code2}, "csrf": {csrf}, "action": {"approve"}}, "")
	if status != http.StatusTooManyRequests {
		t.Fatalf("second approval: %d", status)
	}
	// The code stays usable once the limit allows again.
	if e.web.devices.pending(normalizeUserCode(code2)) == nil {
		t.Fatal("refused approval used up the code")
	}
}

func TestIdPErrorIsNotEchoed(t *testing.T) {
	e := newLoginEnv(t)
	// Stop at the redirect to the IdP and come back with an error.
	jar, _ := cookiejar.New(nil)
	b := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r1, err := b.Get(e.srv.URL + "/auth/login")
	if err != nil {
		t.Fatal(err)
	}
	_ = r1.Body.Close()
	loc, _ := url.Parse(r1.Header.Get("Location"))
	r2, err := b.Get(e.srv.URL + "/auth/callback?state=" + loc.Query().Get("state") + "&error=Call+0900+now")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r2.Body.Close() }()
	if page := body(t, r2); strings.Contains(page, "0900") || r2.StatusCode != http.StatusForbidden {
		t.Fatalf("%d\n%s", r2.StatusCode, page)
	}
}

func TestLogoutRefusesCrossOrigin(t *testing.T) {
	e := newLoginEnv(t)
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/auth/logout", nil)
	req.Header.Set("Origin", "https://evil.example.com")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || len(resp.Cookies()) != 0 {
		t.Fatalf("%d %v", resp.StatusCode, resp.Cookies())
	}
}

func TestSecureCookiesBehindHTTPS(t *testing.T) {
	ext, _ := url.Parse("https://podide.example.com")
	wb := newWeb(LoginConfig{ExternalURL: ext, SessionKey: []byte("0123456789abcdef0123456789abcdef")})
	if !wb.cookies.secure {
		t.Fatal("cookies not Secure for an https external URL")
	}
}

func TestApprovalAtExpiryReachesThePoll(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	dl := newDeviceLogins(func() time.Time { return now })
	d, _ := dl.start("laptop", "192.0.2.1", "192.0.2.1")
	if dl.reserve(d.userCode) == nil {
		t.Fatal("reserve failed")
	}
	now = now.Add(deviceTTL + time.Second) // the IdP round trip took a while
	if !dl.approve(d.userCode, Principal{Owner: "o"}, "tok") {
		t.Fatal("approve failed")
	}
	if got := dl.poll(d.deviceCode); got.Status != "approved" {
		t.Fatalf("poll = %+v", got)
	}
}

func TestStuckApprovalIsDropped(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	dl := newDeviceLogins(func() time.Time { return now })
	for range maxPendingPerIP {
		d, _ := dl.start("c", "192.0.2.1", "192.0.2.1")
		dl.reserve(d.userCode) // and never approved
	}
	now = now.Add(deviceTTL + decidedGrace)
	if _, err := dl.start("c", "192.0.2.1", "192.0.2.1"); err != nil {
		t.Fatalf("stuck approvals still hold the slots: %v", err)
	}
}

func TestClientIP(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	r.RemoteAddr = "10.1.1.1:5555"
	r.Header.Add("X-Forwarded-For", "203.0.113.9, 198.51.100.7")
	for hops, want := range map[int]string{0: "10.1.1.1", 1: "198.51.100.7", 2: "203.0.113.9", 3: "10.1.1.1"} {
		wb := &web{cfg: LoginConfig{ForwardedForHops: hops}}
		if got := wb.clientIP(r); got != want {
			t.Errorf("hops %d: %s, want %s", hops, got, want)
		}
	}
	if got := limitKey("2001:db8:1:2:3:4:5:6"); got != "2001:db8:1:2::/64" {
		t.Errorf("limitKey v6 = %s", got)
	}
	if got := limitKey("192.0.2.1"); got != "192.0.2.1" {
		t.Errorf("limitKey v4 = %s", got)
	}
}
