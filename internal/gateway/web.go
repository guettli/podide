package gateway

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"html/template"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"
)

// LoginConfig enables browser login and `podide login` (device login).
type LoginConfig struct {
	// ExternalURL is the gateway's public URL, e.g. https://podide.example.com.
	ExternalURL *url.URL
	Identity    IdentityProvider
	// SessionKey signs cookies; rotate it to log everybody out.
	SessionKey []byte
	Tokens     TokenStore
	// TokenTTL is how long a CLI token lives; 0 means 30 days.
	TokenTTL time.Duration
	Now      func() time.Time // nil means time.Now
}

const (
	sessionCookie = "podide_session"
	flowCookie    = "podide_oidc"
	sessionTTL    = 12 * time.Hour
	flowTTL       = 10 * time.Minute
	deviceTTL     = 10 * time.Minute
	maxPending    = 1000
	pollInterval  = 2 // seconds
)

type session struct {
	Owner string `json:"o"`
	Name  string `json:"n"`
	CSRF  string `json:"c"`
}

type flow struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Next     string `json:"x"`
}

type web struct {
	cfg     LoginConfig
	cookies *cookies
	devices *deviceLogins
}

func newWeb(cfg LoginConfig) *web {
	if cfg.TokenTTL == 0 {
		cfg.TokenTTL = 30 * 24 * time.Hour
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &web{
		cfg:     cfg,
		cookies: &cookies{key: cfg.SessionKey, secure: cfg.ExternalURL.Scheme == "https", now: cfg.Now},
		devices: &deviceLogins{now: cfg.Now, byDevice: map[string]*deviceLogin{}, byUser: map[string]*deviceLogin{}},
	}
}

func (wb *web) register(mux *http.ServeMux) {
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/cli-login", http.StatusSeeOther)
	})
	mux.HandleFunc("GET /auth/login", wb.login)
	mux.HandleFunc("GET /auth/callback", wb.callback)
	mux.HandleFunc("POST /auth/logout", wb.logout)
	mux.HandleFunc("GET /cli-login", wb.cliLoginPage)
	mux.HandleFunc("POST /cli-login", wb.cliLoginSubmit)
	mux.HandleFunc("POST /api/v1/cli-login/start", wb.cliLoginStart)
	mux.HandleFunc("POST /api/v1/cli-login/poll", wb.cliLoginPoll)
}

// localPath keeps only a same-site path for the post-login redirect.
func localPath(next string) string {
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.HasPrefix(next, `/\`) {
		return "/"
	}
	return next
}

func (wb *web) login(w http.ResponseWriter, r *http.Request) {
	f := flow{State: randomString(24), Nonce: randomString(24), Verifier: randomString(48), Next: localPath(r.URL.Query().Get("next"))}
	if err := wb.cookies.set(w, flowCookie, f, flowTTL); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, wb.cfg.Identity.AuthCodeURL(f.State, f.Nonce, f.Verifier), http.StatusFound)
}

func (wb *web) callback(w http.ResponseWriter, r *http.Request) {
	var f flow
	if err := wb.cookies.get(r, flowCookie, &f); err != nil {
		wb.page(w, http.StatusBadRequest, pageData{Error: "The login took too long or cookies are blocked. Please start again.", Retry: "/auth/login"})
		return
	}
	wb.cookies.clear(w, flowCookie)
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		wb.page(w, http.StatusForbidden, pageData{Error: "The identity provider refused the login: " + e, Retry: "/auth/login?next=" + url.QueryEscape(f.Next)})
		return
	}
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(f.State)) != 1 {
		wb.page(w, http.StatusBadRequest, pageData{Error: "The login state does not match. Please start again.", Retry: "/auth/login"})
		return
	}
	p, err := wb.cfg.Identity.Exchange(r.Context(), q.Get("code"), f.Verifier, f.Nonce)
	if err != nil {
		slog.WarnContext(r.Context(), "oidc login failed", "err", err)
		wb.page(w, http.StatusForbidden, pageData{Error: "The login could not be verified. Please start again.", Retry: "/auth/login"})
		return
	}
	if err := wb.cookies.set(w, sessionCookie, session{Owner: p.Owner, Name: p.Name, CSRF: randomString(24)}, sessionTTL); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	slog.InfoContext(r.Context(), "browser login", "owner", p.Owner, "name", p.Name)
	http.Redirect(w, r, f.Next, http.StatusSeeOther)
}

func (wb *web) logout(w http.ResponseWriter, r *http.Request) {
	var s session
	if wb.cookies.get(r, sessionCookie, &s) == nil && !csrfOK(r, s) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	wb.cookies.clear(w, sessionCookie)
	wb.page(w, http.StatusOK, pageData{Message: "You are logged out."})
}

// requireSession returns the browser session, or redirects to the login
// and returns false.
func (wb *web) requireSession(w http.ResponseWriter, r *http.Request) (session, bool) {
	var s session
	if err := wb.cookies.get(r, sessionCookie, &s); err != nil {
		http.Redirect(w, r, "/auth/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
		return session{}, false
	}
	return s, true
}

// csrfOK checks the form's CSRF token against the session's, and that a
// browser-sent Origin is our own (SameSite=Lax already keeps cross-site
// POSTs from carrying the cookie; this is the second lock).
func csrfOK(r *http.Request, s session) bool {
	return s.CSRF != "" && subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(s.CSRF)) == 1
}

func (wb *web) sameOrigin(r *http.Request) bool {
	o := r.Header.Get("Origin")
	return o == "" || o == wb.cfg.ExternalURL.Scheme+"://"+wb.cfg.ExternalURL.Host
}

func (wb *web) cliLoginPage(w http.ResponseWriter, r *http.Request) {
	s, ok := wb.requireSession(w, r)
	if !ok {
		return
	}
	wb.page(w, http.StatusOK, pageData{User: s.Name, CSRF: s.CSRF, Code: formatUserCode(normalizeUserCode(r.URL.Query().Get("code"))), AskCode: true})
}

func (wb *web) cliLoginSubmit(w http.ResponseWriter, r *http.Request) {
	s, ok := wb.requireSession(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if !csrfOK(r, s) || !wb.sameOrigin(r) {
		wb.page(w, http.StatusBadRequest, pageData{User: s.Name, Error: "The form expired. Please reload the page.", Retry: "/cli-login"})
		return
	}
	code := normalizeUserCode(r.PostFormValue("code"))
	d := wb.devices.byUserCode(code)
	if d == nil {
		wb.page(w, http.StatusOK, pageData{User: s.Name, CSRF: s.CSRF, AskCode: true, Code: formatUserCode(code), Error: "Unknown or expired code. Check the code your terminal shows."})
		return
	}
	switch r.PostFormValue("action") {
	case "approve":
		p := Principal{Owner: s.Owner, Name: s.Name}
		token, err := wb.cfg.Tokens.Create(r.Context(), p, d.client, wb.cfg.TokenTTL)
		if err != nil {
			slog.ErrorContext(r.Context(), "create token", "err", err)
			wb.page(w, http.StatusInternalServerError, pageData{User: s.Name, Error: "Could not create the token; see the gateway log."})
			return
		}
		if !wb.devices.decide(code, p, token) {
			wb.page(w, http.StatusOK, pageData{User: s.Name, Error: "The code expired meanwhile. Run podide login again.", Retry: "/cli-login"})
			return
		}
		slog.InfoContext(r.Context(), "cli login approved", "owner", s.Owner, "client", d.client)
		wb.page(w, http.StatusOK, pageData{User: s.Name, Message: "Approved. You can close this page; the terminal continues."})
	case "deny":
		wb.devices.decide(code, Principal{}, "")
		wb.page(w, http.StatusOK, pageData{User: s.Name, Message: "Denied. The terminal's login was refused."})
	default:
		// The code is valid: show what is asking before approving.
		wb.page(w, http.StatusOK, pageData{User: s.Name, CSRF: s.CSRF, Code: formatUserCode(code), Confirm: true,
			Client: d.client, Started: d.created.UTC().Format("15:04:05 UTC")})
	}
}

type startRequest struct {
	Client string `json:"client"`
}

type startResponse struct {
	DeviceCode              string `json:"deviceCode"`
	UserCode                string `json:"userCode"`
	VerificationURL         string `json:"verificationUrl"`
	VerificationURLComplete string `json:"verificationUrlComplete"`
	ExpiresIn               int    `json:"expiresIn"`
	Interval                int    `json:"interval"`
}

func (wb *web) cliLoginStart(w http.ResponseWriter, r *http.Request) {
	var req startRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body", "")
		return
	}
	d, err := wb.devices.start(cleanClient(req.Client))
	if err != nil {
		writeError(w, http.StatusTooManyRequests, err.Error(), "")
		return
	}
	verify := wb.cfg.ExternalURL.String() + "/cli-login"
	writeJSON(w, http.StatusOK, startResponse{
		DeviceCode:              d.deviceCode,
		UserCode:                formatUserCode(d.userCode),
		VerificationURL:         verify,
		VerificationURLComplete: verify + "?code=" + url.QueryEscape(formatUserCode(d.userCode)),
		ExpiresIn:               int(deviceTTL.Seconds()),
		Interval:                pollInterval,
	})
}

type pollRequest struct {
	DeviceCode string `json:"deviceCode"`
}

type pollResponse struct {
	Status string `json:"status"` // pending, approved, denied, expired
	Token  string `json:"token,omitempty"`
	Owner  string `json:"owner,omitempty"`
	Name   string `json:"name,omitempty"`
}

func (wb *web) cliLoginPoll(w http.ResponseWriter, r *http.Request) {
	var req pollRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body", "")
		return
	}
	writeJSON(w, http.StatusOK, wb.devices.poll(req.DeviceCode))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// cleanClient keeps a printable, short client name for the approval page.
func cleanClient(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) && !unicode.Is(unicode.Cf, r) {
			return r
		}
		return -1
	}, strings.TrimSpace(s))
	if r := []rune(s); len(r) > 64 {
		s = string(r[:64])
	}
	if s == "" {
		s = "unknown"
	}
	return s
}

// Device login (like RFC 8628): the CLI gets a device code to poll with
// and a short user code the user types into the approval page.

const userCodeAlphabet = "BCDFGHJKLMNPQRSTVWXZ" // no vowels: no words, no 0/O 1/I

type deviceLogin struct {
	deviceCode string
	userCode   string
	client     string
	created    time.Time
	expires    time.Time
	status     string // pending, approved, denied
	p          Principal
	token      string
}

type deviceLogins struct {
	mu       sync.Mutex
	now      func() time.Time
	byDevice map[string]*deviceLogin // key: sha256 of the device code
	byUser   map[string]*deviceLogin
}

func deviceKey(code string) string {
	sum := sha256.Sum256([]byte(code))
	return string(sum[:])
}

func (dl *deviceLogins) expireLocked() {
	now := dl.now()
	for k, d := range dl.byDevice {
		if !now.Before(d.expires) {
			delete(dl.byDevice, k)
			delete(dl.byUser, d.userCode)
		}
	}
}

func (dl *deviceLogins) start(client string) (*deviceLogin, error) {
	dl.mu.Lock()
	defer dl.mu.Unlock()
	dl.expireLocked()
	if len(dl.byDevice) >= maxPending {
		return nil, errTooManyLogins
	}
	var userCode string
	for {
		userCode = randomUserCode()
		if _, taken := dl.byUser[userCode]; !taken {
			break
		}
	}
	now := dl.now()
	d := &deviceLogin{deviceCode: randomString(32), userCode: userCode, client: client, created: now, expires: now.Add(deviceTTL), status: "pending"}
	dl.byDevice[deviceKey(d.deviceCode)] = d
	dl.byUser[userCode] = d
	return d, nil
}

var errTooManyLogins = errors.New("too many pending logins; try again in a few minutes")

// byUserCode returns a copy of the pending login for code, or nil.
func (dl *deviceLogins) byUserCode(code string) *deviceLogin {
	dl.mu.Lock()
	defer dl.mu.Unlock()
	dl.expireLocked()
	d, ok := dl.byUser[code]
	if !ok || d.status != "pending" {
		return nil
	}
	c := *d
	return &c
}

// decide approves (token != "") or denies a pending login. It is false
// when the login is gone or already decided.
func (dl *deviceLogins) decide(code string, p Principal, token string) bool {
	dl.mu.Lock()
	defer dl.mu.Unlock()
	dl.expireLocked()
	d, ok := dl.byUser[code]
	if !ok || d.status != "pending" {
		return false
	}
	if token == "" {
		d.status = "denied"
	} else {
		d.status, d.p, d.token = "approved", p, token
	}
	return true
}

// poll reports a login's state; a decided login is answered once and
// then forgotten, so the token is handed out a single time.
func (dl *deviceLogins) poll(deviceCode string) pollResponse {
	dl.mu.Lock()
	defer dl.mu.Unlock()
	dl.expireLocked()
	k := deviceKey(deviceCode)
	d, ok := dl.byDevice[k]
	if !ok {
		return pollResponse{Status: "expired"}
	}
	if d.status == "pending" {
		return pollResponse{Status: "pending"}
	}
	delete(dl.byDevice, k)
	delete(dl.byUser, d.userCode)
	if d.status == "denied" {
		return pollResponse{Status: "denied"}
	}
	return pollResponse{Status: "approved", Token: d.token, Owner: d.p.Owner, Name: d.p.Name}
}

func randomUserCode() string {
	var b strings.Builder
	n := big.NewInt(int64(len(userCodeAlphabet)))
	for range 8 {
		i, err := rand.Int(rand.Reader, n)
		if err != nil {
			panic(err)
		}
		b.WriteByte(userCodeAlphabet[i.Int64()])
	}
	return b.String()
}

// normalizeUserCode accepts "bcdf-ghjk", "BCDF GHJK", ….
func normalizeUserCode(s string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(s) {
		if r >= 'A' && r <= 'Z' {
			b.WriteRune(r)
		}
	}
	if b.Len() > 8 {
		return ""
	}
	return b.String()
}

func formatUserCode(c string) string {
	if len(c) != 8 {
		return c
	}
	return c[:4] + "-" + c[4:]
}

type pageData struct {
	User, CSRF, Code, Client, Started string
	AskCode, Confirm                  bool
	Message, Error, Retry             string
}

var pageTmpl = template.Must(template.New("page").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>podide</title>
<style>
body{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem;color:#222}
h1{font-size:1.4rem} input[name=code]{font:1.4rem ui-monospace,monospace;letter-spacing:.15em;width:11ch;text-transform:uppercase}
button{font:inherit;padding:.4rem 1rem;margin-right:.5rem} .err{color:#b00020} .muted{color:#666;font-size:.9rem}
dl{display:grid;grid-template-columns:auto 1fr;gap:.2rem 1rem} dt{color:#666}
</style></head><body>
<h1>podide</h1>
{{if .User}}<p class="muted">Signed in as {{.User}}</p>{{end}}
{{if .Error}}<p class="err">{{.Error}}</p>{{end}}
{{if .Message}}<p>{{.Message}}</p>{{end}}
{{if .AskCode}}
<form method="post" action="/cli-login">
<p>Enter the code shown by <code>podide login</code> in your terminal:</p>
<p><input name="code" value="{{.Code}}" autocomplete="off" autofocus required> <button>Continue</button></p>
<input type="hidden" name="csrf" value="{{.CSRF}}">
</form>
{{end}}
{{if .Confirm}}
<p>A terminal asks for access to your workspaces:</p>
<dl><dt>Code</dt><dd><code>{{.Code}}</code></dd><dt>Computer</dt><dd>{{.Client}}</dd><dt>Started</dt><dd>{{.Started}}</dd></dl>
<p>Approve only if you just ran <code>podide login</code> and the code matches.</p>
<form method="post" action="/cli-login">
<input type="hidden" name="code" value="{{.Code}}"><input type="hidden" name="csrf" value="{{.CSRF}}">
<button name="action" value="approve">Approve</button><button name="action" value="deny">Deny</button>
</form>
{{end}}
{{if .Retry}}<p><a href="{{.Retry}}">Start again</a></p>{{end}}
</body></html>
`))

func (wb *web) page(w http.ResponseWriter, status int, d pageData) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	// The approval button must not be clickjacked.
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(status)
	if err := pageTmpl.Execute(w, d); err != nil {
		slog.Error("render page", "err", err)
	}
}
