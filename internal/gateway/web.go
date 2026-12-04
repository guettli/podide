package gateway

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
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
	// MaxApprovalsPerHour caps the tokens one owner creates per hour;
	// 0 means 20.
	MaxApprovalsPerHour int
	// ForwardedForHops is how many proxies in front of the gateway append
	// to X-Forwarded-For (an ingress: 1; a cloud load balancer plus an
	// ingress: 2). The client address is the entry that many places from
	// the end. 0 uses the TCP peer.
	ForwardedForHops int
	Now              func() time.Time // nil means time.Now
}

const (
	sessionCookie  = "podide_session"
	flowCookie     = "podide_oidc"
	sessionTTL     = 12 * time.Hour
	flowTTL        = 10 * time.Minute
	pollInterval   = 2 // seconds
	loginPath      = "/cli-login"
	workspacesPath = "/workspaces"
)

type session struct {
	Owner string `json:"o"`
	Name  string `json:"n"`
	CSRF  string `json:"c"`
}

// flow is the state of one OIDC login. It carries the PKCE verifier and
// nonce: the cookie is HttpOnly (and Secure behind https), and both are
// worthless without the authorization code the IdP sends to this gateway.
type flow struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Next     string `json:"x,omitempty"` // a key of afterLogin
}

// afterLogin is where the browser may go after a login. The login takes a
// key of this map, never a URL, so there is no open redirect to get wrong.
var afterLogin = map[string]string{
	"":           loginPath,
	"workspaces": workspacesPath,
}

type web struct {
	cfg       LoginConfig
	manager   Manager // nil: no workspace page
	cookies   *cookies
	devices   *deviceLogins
	approvals *approvals
}

func newWeb(cfg LoginConfig) *web {
	if cfg.TokenTTL == 0 {
		cfg.TokenTTL = 30 * 24 * time.Hour
	}
	if cfg.MaxApprovalsPerHour == 0 {
		cfg.MaxApprovalsPerHour = 20
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &web{
		cfg:       cfg,
		cookies:   &cookies{key: cfg.SessionKey, secure: cfg.ExternalURL.Scheme == "https", now: cfg.Now},
		devices:   newDeviceLogins(cfg.Now),
		approvals: &approvals{now: cfg.Now, limit: cfg.MaxApprovalsPerHour, seen: map[string][]time.Time{}},
	}
}

func (wb *web) register(mux *http.ServeMux) {
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		if wb.manager != nil {
			http.Redirect(w, r, workspacesPath, http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, loginPath, http.StatusSeeOther)
	})
	if wb.manager != nil {
		mux.HandleFunc("GET "+workspacesPath, wb.workspacesPage)
	}
	mux.HandleFunc("GET /auth/login", wb.login)
	mux.HandleFunc("GET /auth/callback", wb.callback)
	mux.HandleFunc("POST /auth/logout", wb.logout)
	mux.HandleFunc("GET "+loginPath, wb.cliLoginPage)
	mux.HandleFunc("POST "+loginPath, wb.cliLoginSubmit)
	mux.HandleFunc("POST /api/v1/cli-login/start", wb.cliLoginStart)
	mux.HandleFunc("POST /api/v1/cli-login/poll", wb.cliLoginPoll)
}

func (wb *web) login(w http.ResponseWriter, r *http.Request) {
	f := flow{State: randomString(24), Nonce: randomString(24), Verifier: randomString(48)}
	if next := r.URL.Query().Get("next"); next != "" {
		if _, ok := afterLogin[next]; ok {
			f.Next = next
		}
	}
	if err := wb.cookies.set(w, flowCookie, f, flowTTL); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, wb.cfg.Identity.AuthCodeURL(f.State, f.Nonce, f.Verifier), http.StatusFound)
}

func (wb *web) callback(w http.ResponseWriter, r *http.Request) {
	var f flow
	if err := wb.cookies.get(r, flowCookie, &f); err != nil {
		wb.page(w, http.StatusBadRequest, pageData{Error: "The login took too long or cookies are blocked. Please start again.", Retry: true})
		return
	}
	wb.cookies.clear(w, flowCookie)
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		// Not echoed: the attacker controls this text.
		slog.InfoContext(r.Context(), "oidc login refused by the IdP", "error", e)
		wb.page(w, http.StatusForbidden, pageData{Error: "The identity provider refused the login.", Retry: true})
		return
	}
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(f.State)) != 1 {
		wb.page(w, http.StatusBadRequest, pageData{Error: "The login state does not match. Please start again.", Retry: true})
		return
	}
	p, err := wb.cfg.Identity.Exchange(r.Context(), q.Get("code"), f.Verifier, f.Nonce)
	if errors.Is(err, ErrNotAllowed) {
		slog.WarnContext(r.Context(), "oidc login not allowed", "err", err)
		wb.page(w, http.StatusForbidden, pageData{Error: "Your account is not allowed to use this gateway."})
		return
	}
	if err != nil {
		slog.WarnContext(r.Context(), "oidc login failed", "err", err)
		wb.page(w, http.StatusForbidden, pageData{Error: "The login could not be verified. Please start again.", Retry: true})
		return
	}
	if err := wb.cookies.set(w, sessionCookie, session{Owner: p.Owner, Name: p.Name, CSRF: randomString(24)}, sessionTTL); err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	slog.InfoContext(r.Context(), "browser login", "owner", p.Owner, "name", p.Name)
	next, ok := afterLogin[f.Next]
	if !ok {
		next = loginPath
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (wb *web) logout(w http.ResponseWriter, r *http.Request) {
	var s session
	if !wb.sameOrigin(r) || (wb.cookies.get(r, sessionCookie, &s) == nil && !csrfOK(r, s)) {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	wb.cookies.clear(w, sessionCookie)
	wb.page(w, http.StatusOK, pageData{Message: "You are logged out."})
}

// requireSession returns the browser session, or redirects to the login
// (which comes back to next, a key of afterLogin) and returns false.
func (wb *web) requireSession(w http.ResponseWriter, r *http.Request, next string) (session, bool) {
	var s session
	if err := wb.cookies.get(r, sessionCookie, &s); err != nil {
		target := "/auth/login"
		if next != "" {
			target += "?next=" + url.QueryEscape(next)
		}
		http.Redirect(w, r, target, http.StatusFound)
		return session{}, false
	}
	return s, true
}

// csrfOK checks the form's CSRF token against the session's.
func csrfOK(r *http.Request, s session) bool {
	return s.CSRF != "" && subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(s.CSRF)) == 1
}

// sameOrigin rejects a POST a browser sent from another site (SameSite=Lax
// already keeps the cookie off such requests; this is the second lock).
func (wb *web) sameOrigin(r *http.Request) bool {
	o := r.Header.Get("Origin")
	return o == "" || o == wb.cfg.ExternalURL.Scheme+"://"+wb.cfg.ExternalURL.Host
}

// clientIP is where a request came from, for limits and for the approval
// page.
func (wb *web) clientIP(r *http.Request) string {
	if n := wb.cfg.ForwardedForHops; n > 0 {
		var parts []string
		for _, h := range r.Header.Values("X-Forwarded-For") {
			parts = append(parts, strings.Split(h, ",")...)
		}
		if len(parts) >= n {
			if ip, err := netip.ParseAddr(strings.TrimSpace(parts[len(parts)-n])); err == nil {
				return ip.Unmap().String()
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// limitKey groups addresses for rate limits: IPv6 by /64, the block one
// host usually has.
func limitKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.Is6() || a.Is4In6() {
		return ip
	}
	p, err := a.Prefix(64)
	if err != nil {
		return ip
	}
	return p.String()
}

func (wb *web) cliLoginPage(w http.ResponseWriter, r *http.Request) {
	s, ok := wb.requireSession(w, r, "")
	if !ok {
		return
	}
	// The code is never taken from the URL: the user types what their own
	// terminal shows, so a link from someone else cannot pre-fill theirs.
	wb.page(w, http.StatusOK, pageData{User: s.Name, CSRF: s.CSRF, AskCode: true})
}

func (wb *web) cliLoginSubmit(w http.ResponseWriter, r *http.Request) {
	s, ok := wb.requireSession(w, r, "")
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if !csrfOK(r, s) || !wb.sameOrigin(r) {
		wb.page(w, http.StatusBadRequest, pageData{User: s.Name, Error: "The form expired. Please reload the page.", Retry: true})
		return
	}
	code := normalizeUserCode(r.PostFormValue("code"))
	unknown := pageData{User: s.Name, CSRF: s.CSRF, AskCode: true, Error: "Unknown or expired code. Check the code your terminal shows."}
	switch r.PostFormValue("action") {
	case "approve":
		wb.approve(w, r, s, code)
	case "deny":
		if !wb.devices.deny(code) {
			wb.page(w, http.StatusOK, unknown)
			return
		}
		wb.page(w, http.StatusOK, pageData{User: s.Name, Message: "Denied. The terminal's login was refused."})
	default:
		d := wb.devices.pending(code)
		if d == nil {
			wb.page(w, http.StatusOK, unknown)
			return
		}
		// Show what asks before approving. Everything but the address and
		// time is what the terminal claims.
		wb.page(w, http.StatusOK, pageData{User: s.Name, CSRF: s.CSRF, Code: formatUserCode(code), Confirm: true,
			Client: d.client, IP: d.ip, Started: ago(wb.cfg.Now().Sub(d.created))})
	}
}

func (wb *web) approve(w http.ResponseWriter, r *http.Request, s session, code string) {
	d := wb.devices.reserve(code)
	if d == nil {
		wb.page(w, http.StatusOK, pageData{User: s.Name, CSRF: s.CSRF, AskCode: true, Error: "Unknown, expired or already used code. Run podide login again if needed."})
		return
	}
	if !wb.approvals.allow(s.Owner) {
		wb.devices.release(code)
		wb.page(w, http.StatusTooManyRequests, pageData{User: s.Name, Error: "Too many logins in the last hour. Please try again later."})
		return
	}
	p := Principal{Owner: s.Owner, Name: s.Name}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	token, err := wb.cfg.Tokens.Create(ctx, p, d.client, wb.cfg.TokenTTL)
	if err != nil {
		wb.devices.release(code)
		slog.ErrorContext(r.Context(), "create token", "err", err)
		wb.page(w, http.StatusInternalServerError, pageData{User: s.Name, Error: "Could not create the token; see the gateway log."})
		return
	}
	if !wb.devices.approve(code, p, token) {
		if err := wb.cfg.Tokens.Delete(context.WithoutCancel(r.Context()), token); err != nil {
			slog.ErrorContext(r.Context(), "delete orphaned token", "err", err)
		}
		wb.page(w, http.StatusOK, pageData{User: s.Name, Error: "The code expired meanwhile. Run podide login again.", Retry: true})
		return
	}
	slog.InfoContext(r.Context(), "cli login approved", "owner", s.Owner, "client", d.client, "ip", d.ip)
	wb.page(w, http.StatusOK, pageData{User: s.Name, Message: "Approved. You can close this page; the terminal continues."})
}

func ago(d time.Duration) string {
	switch {
	case d < 2*time.Second:
		return "just now"
	case d < 2*time.Minute:
		return fmt.Sprintf("%d seconds ago", int(d.Seconds()))
	default:
		return fmt.Sprintf("%d minutes ago", int(d.Minutes()))
	}
}

type startRequest struct {
	Client string `json:"client"`
}

type startResponse struct {
	DeviceCode      string `json:"deviceCode"`
	UserCode        string `json:"userCode"`
	VerificationURL string `json:"verificationUrl"`
	ExpiresIn       int    `json:"expiresIn"`
	Interval        int    `json:"interval"`
}

func (wb *web) cliLoginStart(w http.ResponseWriter, r *http.Request) {
	var req startRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body", "")
		return
	}
	ip := wb.clientIP(r)
	d, err := wb.devices.start(cleanClient(req.Client), ip, limitKey(ip))
	if err != nil {
		writeError(w, http.StatusTooManyRequests, err.Error(), "")
		return
	}
	writeJSON(w, http.StatusOK, startResponse{
		DeviceCode:      d.deviceCode,
		UserCode:        formatUserCode(d.userCode),
		VerificationURL: wb.cfg.ExternalURL.String() + loginPath,
		ExpiresIn:       int(deviceTTL.Seconds()),
		Interval:        pollInterval,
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

type pageData struct {
	User, CSRF, Code, Client, IP, Started string
	AskCode, Confirm, Retry               bool
	Message, Error                        string

	ShowWorkspaces bool
	Workspaces     []workspaceRow
	Environments   []environmentRow
}

type workspaceRow struct {
	Name, Environment, Status string
	Open                      template.URL // empty while it is being deleted
}

type environmentRow struct {
	Name, Description string
	Create            template.URL
}

var pageTmpl = template.Must(template.New("page").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>podide</title>
<style>
body{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem;color:#222}
h1{font-size:1.4rem} input[name=code]{font:1.4rem ui-monospace,monospace;letter-spacing:.15em;width:11ch;text-transform:uppercase}
button{font:inherit;padding:.4rem 1rem;margin-right:.5rem} .err{color:#b00020} .muted{color:#666;font-size:.9rem}
dl{display:grid;grid-template-columns:auto 1fr;gap:.2rem 1rem} dt{color:#666}
h2{font-size:1.1rem;margin-top:1.5rem} table{border-collapse:collapse;width:100%} th,td{text-align:left;padding:.25rem .5rem .25rem 0} th{color:#666;font-weight:normal}
</style></head><body>
<h1>podide</h1>
{{if .User}}<p class="muted">Signed in as {{.User}}</p>{{end}}
{{if .Error}}<p class="err">{{.Error}}</p>{{end}}
{{if .Message}}<p>{{.Message}}</p>{{end}}
{{if .AskCode}}
<form method="post" action="/cli-login">
<p>Enter the code that <code>podide login</code> shows in <strong>your own</strong> terminal:</p>
<p><input name="code" autocomplete="off" autofocus required> <button>Continue</button></p>
<input type="hidden" name="csrf" value="{{.CSRF}}">
</form>
{{end}}
{{if .Confirm}}
<p>A terminal asks for access to your workspaces:</p>
<dl><dt>Code</dt><dd><code>{{.Code}}</code></dd>
<dt>Started</dt><dd>{{.Started}}</dd>
<dt>From address</dt><dd>{{.IP}}</dd>
<dt>Computer</dt><dd>{{.Client}} <span class="muted">(as the terminal reports it, unverified)</span></dd></dl>
<p>Approve only if you just ran <code>podide login</code> yourself and the code matches your terminal.
If someone sent you this code, deny.</p>
<form method="post" action="/cli-login">
<input type="hidden" name="code" value="{{.Code}}"><input type="hidden" name="csrf" value="{{.CSRF}}">
<button name="action" value="approve">Approve</button><button name="action" value="deny">Deny</button>
</form>
{{end}}
{{if .ShowWorkspaces}}
<h2>Your workspaces</h2>
{{if .Workspaces}}<table>
<tr><th>Name</th><th>Environment</th><th>Status</th><th></th></tr>
{{range .Workspaces}}<tr><td><code>{{.Name}}</code></td><td>{{.Environment}}</td><td>{{.Status}}</td>
<td>{{if .Open}}<a href="{{.Open}}">Open in VS Code</a>{{end}}</td></tr>
{{end}}</table>{{else}}<p>You have no workspaces yet.</p>{{end}}
{{if .Environments}}<h2>New workspace</h2>
<ul>{{range .Environments}}<li><a href="{{.Create}}">Create in VS Code: {{.Name}}</a>{{if .Description}} <span class="muted">{{.Description}}</span>{{end}}</li>
{{end}}</ul>{{end}}
<p class="muted">The links need VS Code with the <a href="https://github.com/guettli/podide/releases/latest">podide extension</a>.
In a terminal: <code>podide login</code>, then <code>ssh</code> to a workspace.</p>
<form method="post" action="/auth/logout"><input type="hidden" name="csrf" value="{{.CSRF}}"><button>Log out</button></form>
{{end}}
{{if .Retry}}<p><a href="/auth/login">Start again</a></p>{{end}}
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

// openLink is the extension's link for a workspace or, with env, for a new
// workspace in that environment.
func (wb *web) openLink(workspace, env string) template.URL {
	q := url.Values{"server": {wb.cfg.ExternalURL.String()}}
	if workspace != "" {
		q.Set("workspace", workspace)
	}
	if env != "" {
		q.Set("environment", env)
	}
	// html/template drops URLs with a scheme other than http(s) and mailto.
	// The scheme is fixed and the values are query-encoded, so it is safe
	// to mark; the extension checks the names again.
	return template.URL("vscode://podide.podide/open?" + q.Encode()) //nolint:gosec // see above
}

func (wb *web) workspacesPage(w http.ResponseWriter, r *http.Request) {
	s, ok := wb.requireSession(w, r, "workspaces")
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	list, err := wb.manager.List(ctx, s.Owner)
	if err != nil {
		slog.ErrorContext(r.Context(), "list workspaces", "err", err)
		wb.page(w, http.StatusBadGateway, pageData{User: s.Name, Error: "Could not list your workspaces; see the gateway log. Reload the page to try again."})
		return
	}
	envs, err := wb.manager.Environments(ctx)
	if err != nil {
		slog.ErrorContext(r.Context(), "list environments", "err", err)
		envs = nil // the list of workspaces is still useful
	}
	d := pageData{User: s.Name, CSRF: s.CSRF, ShowWorkspaces: true}
	for _, ws := range list {
		row := workspaceRow{Name: ws.Name, Environment: ws.Environment}
		switch {
		case ws.Deleting:
			row.Status = "deleting"
		case ws.Ready:
			row.Status = "ready"
			row.Open = wb.openLink(ws.Name, "")
		default:
			row.Status = "starting"
			if ws.Reason != "" {
				row.Status += " (" + shorten(ws.Reason, 80) + ")"
			}
			// ssh-proxy waits while the workspace starts.
			row.Open = wb.openLink(ws.Name, "")
		}
		d.Workspaces = append(d.Workspaces, row)
	}
	for _, e := range envs {
		d.Environments = append(d.Environments, environmentRow{Name: e.Name, Description: e.Description, Create: wb.openLink("", e.Name)})
	}
	wb.page(w, http.StatusOK, d)
}

// shorten cuts s to at most n runes.
func shorten(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}
