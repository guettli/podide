// Package gateway is podide's server side: it authenticates developers and
// relays their ssh connections, as WebSockets, to the sshd in their
// workspace pods. The SSH session runs end-to-end between the developer's
// client and that sshd; the gateway only finds the pod and copies bytes.
package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/guettli/podide/internal/sshca"
	"github.com/guettli/podide/internal/workspace"
)

// DefaultSSHPort is where the podide sshd feature listens in a workspace.
const DefaultSSHPort = 2222

// Workspaces looks a workspace up by its owner and name.
type Workspaces interface {
	Get(ctx context.Context, owner, name string) (*workspace.Workspace, error)
}

// Config configures a Gateway.
type Config struct {
	Auth       Authenticator
	Workspaces Workspaces
	// SSHPort is the sshd port in workspace pods; 0 means DefaultSSHPort.
	SSHPort int
	// Dial connects to a workspace's sshd; nil means a TCP dial with a 10 s
	// timeout. Tests point it at a local listener.
	Dial func(ctx context.Context, addr string) (net.Conn, error)
	// PingInterval and PingTimeout bound how long a vanished client keeps a
	// tunnel open; 0 means 30 s each.
	PingInterval, PingTimeout time.Duration
	// Login enables the browser login and `podide login`; nil disables
	// them (tokens then come from elsewhere, e.g. a static token file).
	Login *LoginConfig
	// Manager enables the workspace API (create, list, delete); nil
	// disables it.
	Manager Manager
	// MaxWorkspaces caps workspaces per owner; 0 means
	// DefaultMaxWorkspaces.
	MaxWorkspaces int
	// CA signs user certificates; nil disables the certificate endpoints.
	CA *sshca.CA
	// CertTTL is how long user certificates are valid; 0 means
	// DefaultCertTTL.
	CertTTL time.Duration
}

// Gateway serves podide's HTTP API.
type Gateway struct {
	cfg Config
	mux *http.ServeMux

	mu      sync.Mutex
	tunnels map[*websocket.Conn]struct{}

	web *web // nil without Login

	createLocks ownerLocks
}

// New returns a Gateway.
func New(cfg Config) *Gateway {
	if cfg.SSHPort == 0 {
		cfg.SSHPort = DefaultSSHPort
	}
	if cfg.Dial == nil {
		cfg.Dial = func(ctx context.Context, addr string) (net.Conn, error) {
			d := net.Dialer{Timeout: 10 * time.Second}
			return d.DialContext(ctx, "tcp", addr)
		}
	}
	if cfg.PingInterval == 0 {
		cfg.PingInterval = 30 * time.Second
	}
	if cfg.PingTimeout == 0 {
		cfg.PingTimeout = 30 * time.Second
	}
	if cfg.CertTTL == 0 {
		cfg.CertTTL = DefaultCertTTL
	}
	if cfg.MaxWorkspaces == 0 {
		cfg.MaxWorkspaces = DefaultMaxWorkspaces
	}
	g := &Gateway{cfg: cfg, mux: http.NewServeMux(), tunnels: map[*websocket.Conn]struct{}{}}
	g.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok\n")
	})
	g.mux.HandleFunc("GET /api/v1/workspaces/{name}/ssh", g.connectSSH)
	if cfg.Manager != nil {
		g.registerAPI()
	}
	if cfg.CA != nil {
		g.mux.HandleFunc("POST /api/v1/ssh/certificate", g.signCert)
		g.mux.HandleFunc("GET /api/v1/ssh/user-ca", g.userCA)
	}
	if cfg.Login != nil {
		g.web = newWeb(*cfg.Login)
		if cfg.Manager != nil {
			g.web.gw = g
		}
		g.web.register(g.mux)
	}
	return g
}

// ServeHTTP implements http.Handler.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.mux.ServeHTTP(w, r)
}

// writeError answers with {"error": msg, "code": code}; code is what
// clients branch on (workspace-starting, …), msg is for humans.
func writeError(w http.ResponseWriter, status int, msg, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Error string `json:"error"`
		Code  string `json:"code,omitempty"`
	}{msg, code})
}

// authenticate answers 401 for missing or bad credentials and 502 when
// they could not be checked.
func (g *Gateway) authenticate(w http.ResponseWriter, r *http.Request) (Principal, bool) {
	p, err := g.cfg.Auth.Authenticate(r)
	if errors.Is(err, ErrUnauthenticated) {
		writeError(w, http.StatusUnauthorized, "missing or invalid token; run podide login", "unauthenticated")
		return Principal{}, false
	}
	if err != nil {
		slog.ErrorContext(r.Context(), "authenticate", "err", err)
		writeError(w, http.StatusBadGateway, "cannot check the token; see the gateway log", "backend-error")
		return Principal{}, false
	}
	return p, true
}

// connectSSH relays a WebSocket to the workspace's sshd. Only a bearer
// token authenticates it, never a cookie: a cookie would let any web page
// the user visits open the tunnel (cross-site WebSocket hijacking).
func (g *Gateway) connectSSH(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	p, ok := g.authenticate(w, r)
	if !ok {
		return
	}
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		writeError(w, http.StatusBadRequest, "not a WebSocket upgrade; use podide ssh-proxy", "")
		return
	}
	ws, err := g.cfg.Workspaces.Get(r.Context(), p.Owner, name)
	switch {
	case errors.Is(err, workspace.ErrNotFound):
		writeError(w, http.StatusNotFound, "workspace "+name+" not found", "workspace-not-found")
		return
	case err != nil:
		slog.ErrorContext(r.Context(), "get workspace", "workspace", name, "err", err)
		writeError(w, http.StatusBadGateway, "cannot look up the workspace; see the gateway log", "backend-error")
		return
	case ws.Owner == "" || ws.Owner != p.Owner || ws.Deleting:
		// Names are per owner, so the lookup only finds the caller's own;
		// this is the second lock. The same answer as for a missing one.
		slog.InfoContext(r.Context(), "ssh tunnel refused", "workspace", name, "caller", p.Owner, "deleting", ws.Deleting)
		writeError(w, http.StatusNotFound, "workspace "+name+" not found", "workspace-not-found")
		return
	case !ws.Ready:
		msg := "workspace " + name + " is not ready yet"
		if ws.Reason != "" {
			msg += " (" + ws.Reason + ")"
		}
		writeError(w, http.StatusConflict, msg, "workspace-starting")
		return
	}
	ip, err := netip.ParseAddr(ws.PodIP)
	if err != nil || !podAddr(ip) {
		slog.ErrorContext(r.Context(), "workspace has an unusable pod IP", "workspace", name, "ip", ws.PodIP)
		writeError(w, http.StatusBadGateway, "the workspace reports an unusable pod IP; see the gateway log", "backend-error")
		return
	}
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(g.cfg.SSHPort))
	backend, err := g.cfg.Dial(r.Context(), addr)
	if err != nil {
		slog.ErrorContext(r.Context(), "dial sshd", "workspace", name, "addr", addr, "err", err)
		writeError(w, http.StatusBadGateway, "cannot reach the workspace's sshd; see the gateway log", "sshd-unreachable")
		return
	}
	defer func() { _ = backend.Close() }()
	// No OriginPatterns: Accept refuses a cross-origin browser request, and
	// ssh-proxy sends no Origin.
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		return // Accept has answered the request.
	}
	if !g.track(c) {
		_ = c.Close(websocket.StatusTryAgainLater, "gateway restarting, reconnect")
		return
	}
	defer g.untrack(c)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	conn := websocket.NetConn(ctx, c, websocket.MessageBinary)
	defer func() { _ = conn.Close() }()
	// A client gone without closing (a laptop asleep) would keep the tunnel
	// open forever: ping it and end the tunnel when it stops answering. The
	// relay's reads process the pongs.
	go g.pingLoop(ctx, c, conn, name)

	start := time.Now()
	slog.InfoContext(ctx, "ssh tunnel open", "workspace", name, "owner", p.Owner)
	up, down := relay(conn, backend)
	slog.InfoContext(ctx, "ssh tunnel closed", "workspace", name, "owner", p.Owner,
		"bytes_up", up, "bytes_down", down, "duration", time.Since(start).Round(time.Second))
}

// podAddr reports whether ip can be a pod's address: not loopback,
// unspecified, link-local or multicast, which a broken or forged status
// could otherwise point the gateway at.
func podAddr(ip netip.Addr) bool {
	return ip.IsValid() && !ip.IsLoopback() && !ip.IsUnspecified() &&
		!ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() && !ip.IsMulticast()
}

// track registers an open tunnel; it is false once Shutdown has begun.
func (g *Gateway) track(c *websocket.Conn) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.tunnels == nil {
		return false
	}
	g.tunnels[c] = struct{}{}
	return true
}

func (g *Gateway) untrack(c *websocket.Conn) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.tunnels, c)
}

// Shutdown closes every open tunnel with "try again later" (1013, not
// 1001: clients read "going away" as a normal end), so clients learn
// why their ssh session ended, and refuses new ones. http.Server.Shutdown
// does not wait for these hijacked connections.
func (g *Gateway) Shutdown() {
	g.mu.Lock()
	open := g.tunnels
	g.tunnels = nil
	g.mu.Unlock()
	for c := range open {
		_ = c.Close(websocket.StatusTryAgainLater, "gateway restarting, reconnect")
	}
}

func (g *Gateway) pingLoop(ctx context.Context, c *websocket.Conn, conn net.Conn, name string) {
	t := time.NewTicker(g.cfg.PingInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			pctx, pcancel := context.WithTimeout(ctx, g.cfg.PingTimeout)
			err := c.Ping(pctx)
			pcancel()
			if err != nil && ctx.Err() == nil {
				slog.InfoContext(ctx, "ssh tunnel: client stopped answering pings", "workspace", name)
				_ = conn.Close()
				return
			}
		}
	}
}

// relay copies between a and b until one side ends, then closes both so
// the other copy ends too. It returns the bytes copied a→b and b→a.
func relay(a, b net.Conn) (aToB, bToA int64) {
	var wg sync.WaitGroup
	var once sync.Once
	closeBoth := func() {
		once.Do(func() {
			_ = a.Close()
			_ = b.Close()
		})
	}
	wg.Add(2)
	go func() {
		defer wg.Done()
		aToB, _ = io.Copy(b, a)
		closeBoth()
	}()
	go func() {
		defer wg.Done()
		bToA, _ = io.Copy(a, b)
		closeBoth()
	}()
	wg.Wait()
	return aToB, bToA
}
