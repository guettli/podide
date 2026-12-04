package client

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

// ResolvePrefix returns prefix, or AliasPrefix of server if prefix is
// empty.
func ResolvePrefix(prefix, server string) (string, error) {
	if prefix != "" {
		return prefix, nil
	}
	u, err := ParseServer(server)
	if err != nil {
		return "", err
	}
	return AliasPrefix(u), nil
}

// AliasPrefix is the default host alias prefix for a gateway: its host
// name (podide.example.com--<workspace>), with a non-default port as
// -<port>; a gateway with a path, or a host name that is no valid prefix,
// gets podide-<12 hex digits of SHA-256 of the canonical URL>. The VS Code
// extension and the gateway's web page compute the same, so links match the
// ssh config.
func AliasPrefix(u *url.URL) string {
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		port = ""
	}
	path := u.EscapedPath()
	if path == "/" {
		path = ""
	}
	if path == "" {
		p := host
		if port != "" {
			p += "-" + port
		}
		if ValidAliasPrefix(p) {
			return p
		}
	}
	hostPort := host
	if strings.Contains(host, ":") {
		hostPort = "[" + host + "]"
	}
	if port != "" {
		hostPort += ":" + port
	}
	sum := sha256.Sum256([]byte(u.Scheme + "://" + hostPort + path))
	return "podide-" + hex.EncodeToString(sum[:])[:12]
}

// defaultStartWait covers a resume: the new Pod is usually up in seconds,
// but its image may have to be pulled first.
const defaultStartWait = 3 * time.Minute

var (
	aliasPrefixRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)
	// Must match the gateway's rule (workspace.ValidName).
	workspaceRE = regexp.MustCompile(`^[a-z]([a-z0-9-]{0,38}[a-z0-9])?$`)
)

// ValidAliasPrefix reports whether p can start a host alias: lowercase host
// characters, no "--" (the separator), no leading or trailing '-' or '.'.
func ValidAliasPrefix(p string) bool {
	return aliasPrefixRE.MatchString(p) && !strings.Contains(p, "--")
}

// ValidWorkspace reports whether name is a workspace name: a DNS label of
// at most 40 characters that starts with a letter, without "--", so it
// never clashes with the alias separator.
func ValidWorkspace(name string) bool {
	return workspaceRE.MatchString(name) && !strings.Contains(name, "--")
}

// ParseHostAlias returns the workspace of alias <prefix>--<workspace>, as
// ssh passes it (%n).
func ParseHostAlias(alias, prefix string) (string, error) {
	ws, ok := strings.CutPrefix(alias, prefix+"--")
	if !ok || !ValidWorkspace(ws) {
		return "", fmt.Errorf("host alias %q is not %s--<workspace>", alias, prefix)
	}
	return ws, nil
}

// ProxyOptions configure Proxy.
type ProxyOptions struct {
	Server    string
	TokenFile string // "" means TokenFile(Server)
	// StartWait is how long to wait for a starting workspace; 0 means
	// three minutes.
	StartWait time.Duration
	// RetryEvery is the pause between attempts; 0 means three seconds.
	RetryEvery time.Duration
	// Progress gets "workspace is starting" notes; ssh shows stderr.
	Progress io.Writer
}

// TunnelURL is the gateway's WebSocket endpoint for a workspace's sshd.
func TunnelURL(u *url.URL, workspace string) string {
	return u.String() + "/api/v1/workspaces/" + url.PathEscape(workspace) + "/ssh"
}

// Proxy relays in and out (ssh's ProxyCommand stdio) through the gateway's
// WebSocket tunnel to the workspace's sshd until either side closes.
func Proxy(ctx context.Context, in io.Reader, out io.Writer, workspace string, opts ProxyOptions) error {
	if !ValidWorkspace(workspace) {
		return fmt.Errorf("invalid workspace name %q", workspace)
	}
	u, err := ParseServer(opts.Server)
	if err != nil {
		return err
	}
	tokenFile := opts.TokenFile
	if tokenFile == "" {
		if tokenFile, err = TokenFile(u); err != nil {
			return err
		}
	}
	token, err := ReadToken(tokenFile)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c, err := dialTunnel(ctx, TunnelURL(u, workspace), token, opts)
	if err != nil {
		return err
	}
	conn := websocket.NetConn(ctx, c, websocket.MessageBinary)
	defer func() { _ = conn.Close() }()
	var inputDone atomic.Bool
	go func() {
		// ssh closed its end: end the tunnel, which ends the copy below.
		_, _ = io.Copy(conn, in)
		inputDone.Store(true)
		_ = conn.Close()
	}()
	_, err = io.Copy(out, conn)
	// A normal close arrives as io.EOF; any other close status carries the
	// gateway's reason ("cannot reach sshd"), which ssh alone would not show.
	if err != nil && !inputDone.Load() && !errors.Is(err, io.EOF) && ctx.Err() == nil {
		var ce websocket.CloseError
		if errors.As(err, &ce) {
			return fmt.Errorf("ssh tunnel closed by the gateway (%d): %s", ce.Code, printable(ce.Reason))
		}
		return fmt.Errorf("ssh tunnel: %w", err)
	}
	return nil
}

// noRedirects refuses every redirect: one could send the token over plain
// http or to another host.
var noRedirects = &http.Client{
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("the gateway answered with a redirect; check --server")
	},
}

// dialTimeout bounds one attempt to open the tunnel.
const dialTimeout = 30 * time.Second

// dialTunnel opens the tunnel. While the gateway answers 409
// workspace-starting it retries for opts.StartWait; once it has seen that,
// it also retries 502, a new Pod whose sshd is not listening yet.
func dialTunnel(ctx context.Context, target, token string, opts ProxyOptions) (*websocket.Conn, error) {
	wait, every := opts.StartWait, opts.RetryEvery
	if wait == 0 {
		wait = defaultStartWait
	}
	if every == 0 {
		every = 3 * time.Second
	}
	progress := opts.Progress
	if progress == nil {
		progress = io.Discard
	}
	deadline := time.Now().Add(wait)
	starting := false
	for {
		dctx, dcancel := context.WithTimeout(ctx, dialTimeout)
		c, resp, err := websocket.Dial(dctx, target, &websocket.DialOptions{
			HTTPClient: noRedirects,
			HTTPHeader: http.Header{"Authorization": []string{"Bearer " + token}},
		})
		dcancel()
		if err == nil {
			return c, nil
		}
		code, derr := dialError(resp, err)
		retry := resp != nil && ((resp.StatusCode == http.StatusConflict && code == "workspace-starting") ||
			(starting && resp.StatusCode == http.StatusBadGateway))
		if !retry || time.Now().After(deadline) {
			return nil, derr
		}
		if !starting {
			_, _ = fmt.Fprintln(progress, "podide: workspace is starting, waiting...")
			starting = true
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(every):
		}
	}
}

// dialError turns a refused upgrade into the gateway's message and returns
// its error code (workspace-starting, …). It closes resp.Body.
func dialError(resp *http.Response, err error) (string, error) {
	if resp == nil {
		return "", fmt.Errorf("ssh tunnel: %w", err)
	}
	msg, code := printable(resp.Status), ""
	if resp.Body != nil {
		var body struct {
			Error string `json:"error"`
			Code  string `json:"code"`
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if json.Unmarshal(b, &body) == nil && body.Error != "" {
			msg, code = printable(body.Error), body.Code
		}
	}
	return code, fmt.Errorf("ssh tunnel refused (%d): %s", resp.StatusCode, msg)
}
