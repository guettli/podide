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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/guettli/podide/internal/workspace"
)

// DefaultSSHPort is where the podide sshd feature listens in a workspace.
const DefaultSSHPort = 2222

// Workspaces looks workspaces up.
type Workspaces interface {
	Get(ctx context.Context, name string) (*workspace.Workspace, error)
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
}

// Gateway serves podide's HTTP API.
type Gateway struct {
	cfg Config
	mux *http.ServeMux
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
	g := &Gateway{cfg: cfg, mux: http.NewServeMux()}
	g.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok\n")
	})
	g.mux.HandleFunc("GET /api/v1/workspaces/{name}/ssh", g.connectSSH)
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

// connectSSH relays a WebSocket to the workspace's sshd. Only a bearer
// token authenticates it, never a cookie: a cookie would let any web page
// the user visits open the tunnel (cross-site WebSocket hijacking).
func (g *Gateway) connectSSH(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	p, err := g.cfg.Auth.Authenticate(r)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "missing or invalid token; run podide login", "unauthenticated")
		return
	}
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		writeError(w, http.StatusBadRequest, "not a WebSocket upgrade; use podide ssh-proxy", "")
		return
	}
	ws, err := g.cfg.Workspaces.Get(r.Context(), name)
	switch {
	case errors.Is(err, workspace.ErrNotFound):
		writeError(w, http.StatusNotFound, "workspace "+name+" not found", "workspace-not-found")
		return
	case err != nil:
		slog.ErrorContext(r.Context(), "get workspace", "workspace", name, "err", err)
		writeError(w, http.StatusBadGateway, "cannot look up the workspace; see the gateway log", "")
		return
	case ws.Owner == "" || ws.Owner != p.Owner:
		// Checked before readiness, so others learn nothing about its state.
		writeError(w, http.StatusForbidden, "only the workspace's owner can connect to it", "forbidden")
		return
	case !ws.Ready:
		msg := "workspace " + name + " is not ready yet"
		if ws.Reason != "" {
			msg += " (" + ws.Reason + ")"
		}
		writeError(w, http.StatusConflict, msg, "workspace-starting")
		return
	}
	addr := net.JoinHostPort(ws.PodIP, strconv.Itoa(g.cfg.SSHPort))
	backend, err := g.cfg.Dial(r.Context(), addr)
	if err != nil {
		slog.ErrorContext(r.Context(), "dial sshd", "workspace", name, "addr", addr, "err", err)
		writeError(w, http.StatusBadGateway, "cannot reach the workspace's sshd; see the gateway log", "")
		return
	}
	defer func() { _ = backend.Close() }()
	// No OriginPatterns: Accept refuses a cross-origin browser request, and
	// ssh-proxy sends no Origin.
	c, err := websocket.Accept(w, r, nil)
	if err != nil {
		return // Accept has answered the request.
	}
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
