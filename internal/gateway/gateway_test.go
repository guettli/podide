package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/guettli/podide/internal/client"
	"github.com/guettli/podide/internal/sshca"
	"github.com/guettli/podide/internal/workspace"
)

type fakeWorkspaces map[string]*workspace.Workspace

// Get ignores the owner, so the tests exercise the gateway's own check.
func (f fakeWorkspaces) Get(_ context.Context, _, name string) (*workspace.Workspace, error) {
	if name == "api-error" {
		return nil, errors.New("etcd is down")
	}
	if w, ok := f[name]; ok {
		return w, nil
	}
	return nil, workspace.ErrNotFound
}

func writeTokens(t *testing.T, lines ...string) *StaticTokens {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tokens")
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := LoadStaticTokens(path)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// testCA is the CA of the test gateways; startSSHServer trusts it.
var testCA = func() *sshca.CA {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		panic(err)
	}
	return sshca.New(s)
}()

// startSSHServer runs a minimal sshd that, like a workspace's, accepts
// only certificates of testCA for alice's principal, and answers "exec"
// requests with "ran: <command>".
func startSSHServer(t *testing.T) string {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	caKey, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(testCA.PublicKey()))
	checker := &ssh.CertChecker{IsUserAuthority: func(k ssh.PublicKey) bool { return string(k.Marshal()) == string(caKey.Marshal()) }}
	principal := sshca.OwnerPrincipal("alice")
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			cert, ok := key.(*ssh.Certificate)
			if !ok {
				return nil, errors.New("only certificates")
			}
			// Like AuthorizedPrincipalsFile: the owner's principal, whatever
			// the login name.
			if err := checker.CheckCert(principal, cert); err != nil {
				return nil, err
			}
			return checker.Authenticate(&principalConn{meta, principal}, key)
		},
	}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go serveSSH(nc, cfg)
		}
	}()
	return ln.Addr().String()
}

// principalConn reports principal as the user, so CertChecker.Authenticate
// checks the certificate against it.
type principalConn struct {
	ssh.ConnMetadata
	principal string
}

func (c *principalConn) User() string { return c.principal }

func serveSSH(nc net.Conn, cfg *ssh.ServerConfig) {
	_, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nch := range chans {
		if nch.ChannelType() != "session" {
			_ = nch.Reject(ssh.UnknownChannelType, "")
			continue
		}
		ch, chReqs, err := nch.Accept()
		if err != nil {
			continue
		}
		go func() {
			for req := range chReqs {
				if req.Type != "exec" {
					_ = req.Reply(false, nil)
					continue
				}
				var p struct{ Command string }
				_ = ssh.Unmarshal(req.Payload, &p)
				_ = req.Reply(true, nil)
				_, _ = fmt.Fprintf(ch, "ran: %s", p.Command)
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
				_ = ch.Close()
			}
		}()
	}
}

func newTestGateway(t *testing.T, ws fakeWorkspaces, sshdAddr string) *httptest.Server {
	t.Helper()
	g := New(Config{
		Auth:       writeTokens(t, HashToken("alice-token")+" alice", HashToken("bob-token")+" bob"),
		Workspaces: ws,
		CA:         testCA,
		Dial: func(ctx context.Context, addr string) (net.Conn, error) {
			if addr != "10.0.0.5:2222" {
				return nil, fmt.Errorf("unexpected addr %s", addr)
			}
			var d net.Dialer
			return d.DialContext(ctx, "tcp", sshdAddr)
		},
	})
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	return srv
}

func tokenFile(t *testing.T, token string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "token")
	if err := client.WriteToken(path, token); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestSSHThroughGateway runs a real SSH session: ssh client → podide's
// ProxyCommand → gateway WebSocket → sshd.
func TestSSHThroughGateway(t *testing.T) {
	sshd := startSSHServer(t)
	srv := newTestGateway(t, fakeWorkspaces{
		"ws-1": {Name: "ws-1", Owner: "alice", Ready: true, PodIP: "10.0.0.5"},
	}, sshd)

	// The ProxyCommand's stdio, as ssh would wire it.
	sshSide, proxySide := net.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	proxyDone := make(chan error, 1)
	go func() {
		proxyDone <- client.Proxy(ctx, proxySide, proxySide, "ws-1", client.ProxyOptions{
			Server: srv.URL, TokenFile: tokenFile(t, "alice-token"),
		})
	}()

	certSigner := aliceCertSigner(t, srv.URL)
	cc, chans, reqs, err := ssh.NewClientConn(sshSide, "podide--ws-1", &ssh.ClientConfig{
		User:            "vscode",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(certSigner)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         10 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	sc := ssh.NewClient(cc, chans, reqs)
	sess, err := sc.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	out, err := sess.Output("uname -a")
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "ran: uname -a" {
		t.Errorf("output = %q", out)
	}
	_ = sc.Close()
	_ = proxySide.Close()
	if err := <-proxyDone; err != nil {
		t.Logf("proxy ended with %v", err)
	}
}

// aliceCertSigner gets alice a certificate the way the CLI does and
// returns a signer that presents it.
func aliceCertSigner(t *testing.T, server string) ssh.Signer {
	t.Helper()
	dir := t.TempDir()
	keyFile, certFile := filepath.Join(dir, "id_ed25519"), filepath.Join(dir, "cert.pub")
	if _, err := client.RefreshCert(context.Background(), client.CertOptions{
		Server: server, TokenFile: tokenFile(t, "alice-token"), KeyFile: keyFile, CertFile: certFile,
	}); err != nil {
		t.Fatal(err)
	}
	keyPEM, _ := os.ReadFile(keyFile)
	key, err := ssh.ParsePrivateKey(keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	certLine, _ := os.ReadFile(certFile)
	pub, _, _, _, err := ssh.ParseAuthorizedKey(certLine)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := ssh.NewCertSigner(pub.(*ssh.Certificate), key)
	if err != nil {
		t.Fatal(err)
	}
	return cs
}

func TestCertificateEndpoints(t *testing.T) {
	srv := newTestGateway(t, fakeWorkspaces{}, "127.0.0.1:1")
	resp, err := http.Get(srv.URL + "/api/v1/ssh/user-ca")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(b) != testCA.PublicKey() {
		t.Errorf("user-ca = %q", b)
	}
	post := func(token, body string) int {
		req, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/ssh/certificate", strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if got := post("", `{"publicKey":"x"}`); got != http.StatusUnauthorized {
		t.Errorf("no token: %d", got)
	}
	if got := post("alice-token", `{"publicKey":"not a key"}`); got != http.StatusBadRequest {
		t.Errorf("bad key: %d", got)
	}
	// Bob's certificate does not open alice's workspace sshd.
	sshd := startSSHServer(t)
	bobDir := t.TempDir()
	if _, err := client.RefreshCert(context.Background(), client.CertOptions{
		Server: srv.URL, TokenFile: tokenFile(t, "bob-token"),
		KeyFile: filepath.Join(bobDir, "id"), CertFile: filepath.Join(bobDir, "cert.pub"),
	}); err != nil {
		t.Fatal(err)
	}
	keyPEM, _ := os.ReadFile(filepath.Join(bobDir, "id"))
	key, _ := ssh.ParsePrivateKey(keyPEM)
	certLine, _ := os.ReadFile(filepath.Join(bobDir, "cert.pub"))
	pub, _, _, _, _ := ssh.ParseAuthorizedKey(certLine)
	cs, _ := ssh.NewCertSigner(pub.(*ssh.Certificate), key)
	_, err = ssh.Dial("tcp", sshd, &ssh.ClientConfig{
		User: "vscode", Auth: []ssh.AuthMethod{ssh.PublicKeys(cs)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
	})
	if err == nil {
		t.Fatal("bob's certificate opened alice's sshd")
	}
}

func TestConnectSSHRefusals(t *testing.T) {
	srv := newTestGateway(t, fakeWorkspaces{
		"ws-1":     {Name: "ws-1", Owner: "alice", Ready: true, PodIP: "10.0.0.5"},
		"starting": {Name: "starting", Owner: "alice", Reason: "PodPending"},
		"orphan":   {Name: "orphan", Ready: true, PodIP: "10.0.0.5"},
		"loopback": {Name: "loopback", Owner: "alice", Ready: true, PodIP: "127.0.0.1"},
		"garbage":  {Name: "garbage", Owner: "alice", Ready: true, PodIP: "not-an-ip"},
		"down":     {Name: "down", Owner: "alice", Ready: true, PodIP: "10.0.0.9"},
	}, "127.0.0.1:1")
	for _, tc := range []struct {
		name, path, token string
		upgrade           bool
		status            int
		code              string
	}{
		{"no token", "/api/v1/workspaces/ws-1/ssh", "", true, http.StatusUnauthorized, "unauthenticated"},
		{"bad token", "/api/v1/workspaces/ws-1/ssh", "nope", true, http.StatusUnauthorized, "unauthenticated"},
		{"no upgrade", "/api/v1/workspaces/ws-1/ssh", "alice-token", false, http.StatusBadRequest, ""},
		{"missing", "/api/v1/workspaces/nope/ssh", "alice-token", true, http.StatusNotFound, "workspace-not-found"},
		{"other owner", "/api/v1/workspaces/ws-1/ssh", "bob-token", true, http.StatusNotFound, "workspace-not-found"},
		{"other owner, not ready", "/api/v1/workspaces/starting/ssh", "bob-token", true, http.StatusNotFound, "workspace-not-found"},
		{"no owner", "/api/v1/workspaces/orphan/ssh", "alice-token", true, http.StatusNotFound, "workspace-not-found"},
		{"starting", "/api/v1/workspaces/starting/ssh", "alice-token", true, http.StatusConflict, "workspace-starting"},
		{"api error", "/api/v1/workspaces/api-error/ssh", "alice-token", true, http.StatusBadGateway, "backend-error"},
		{"loopback ip", "/api/v1/workspaces/loopback/ssh", "alice-token", true, http.StatusBadGateway, "backend-error"},
		{"garbage ip", "/api/v1/workspaces/garbage/ssh", "alice-token", true, http.StatusBadGateway, "backend-error"},
		{"sshd down", "/api/v1/workspaces/down/ssh", "alice-token", true, http.StatusBadGateway, "sshd-unreachable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, _ := http.NewRequest(http.MethodGet, srv.URL+tc.path, nil)
			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}
			if tc.upgrade {
				req.Header.Set("Upgrade", "websocket")
				req.Header.Set("Connection", "Upgrade")
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = resp.Body.Close() }()
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != tc.status || (tc.code != "" && !bytes.Contains(body, []byte(`"code":"`+tc.code+`"`))) {
				t.Errorf("status %d body %s; want %d code %q", resp.StatusCode, body, tc.status, tc.code)
			}
		})
	}
}

func TestLoadStaticTokensRejectsBadLines(t *testing.T) {
	h := HashToken("x")
	for name, content := range map[string]string{
		"not a hash": "# comment\n\nnot-a-hash alice\n",
		"no owner":   h + "\n",
		"extra":      h + " alice bob\n",
		"duplicate":  h + " alice\n" + h + " bob\n",
	} {
		path := filepath.Join(t.TempDir(), "tokens")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadStaticTokens(path); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	path := filepath.Join(t.TempDir(), "tokens")
	if err := os.WriteFile(path, []byte(h+"\talice\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadStaticTokens(path); err != nil {
		t.Errorf("tab separator: %v", err)
	}
}

func TestConnectSSHRefusesCrossOrigin(t *testing.T) {
	srv := newTestGateway(t, fakeWorkspaces{
		"ws-1": {Name: "ws-1", Owner: "alice", Ready: true, PodIP: "10.0.0.5"},
	}, startSSHServer(t))
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/workspaces/ws-1/ssh", nil)
	req.Header.Set("Authorization", "Bearer alice-token")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	req.Header.Set("Origin", "https://evil.example.com")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", resp.StatusCode)
	}
}

// TestShutdownClosesTunnels checks that clients learn why the tunnel ended.
func TestShutdownClosesTunnels(t *testing.T) {
	sshd := startSSHServer(t)
	g := New(Config{
		Auth:       writeTokens(t, HashToken("alice-token")+" alice"),
		Workspaces: fakeWorkspaces{"ws-1": {Name: "ws-1", Owner: "alice", Ready: true, PodIP: "10.0.0.5"}},
		Dial: func(ctx context.Context, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", sshd)
		},
	})
	srv := httptest.NewServer(g)
	defer srv.Close()
	inR, inW := io.Pipe()
	defer func() { _ = inW.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- client.Proxy(ctx, inR, io.Discard, "ws-1", client.ProxyOptions{Server: srv.URL, TokenFile: tokenFile(t, "alice-token")})
	}()
	// Wait until the tunnel is registered.
	for range 200 {
		g.mu.Lock()
		n := len(g.tunnels)
		g.mu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	g.Shutdown()
	err := <-done
	if err == nil || !strings.Contains(err.Error(), "(1013): gateway restarting, reconnect") {
		t.Fatalf("err = %v", err)
	}
}
