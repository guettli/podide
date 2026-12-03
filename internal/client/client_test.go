package client

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestParseServer(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		ok       bool
	}{
		{"https://podide.example.com/", "https://podide.example.com", true},
		{" https://podide.example.com:8443 ", "https://podide.example.com:8443", true},
		{"http://localhost:8080", "http://localhost:8080", true},
		{"http://127.0.0.1:8080", "http://127.0.0.1:8080", true},
		{"http://podide.example.com", "", false},
		{"ftp://podide.example.com", "", false},
		{"https://user@podide.example.com", "", false},
		{"https://podide.example.com?x=1", "", false},
		{"", "", false},
	} {
		u, err := ParseServer(tc.in)
		if (err == nil) != tc.ok {
			t.Errorf("ParseServer(%q) err = %v, want ok=%v", tc.in, err, tc.ok)
			continue
		}
		if tc.ok && u.String() != tc.want {
			t.Errorf("ParseServer(%q) = %q, want %q", tc.in, u, tc.want)
		}
	}
}

func TestTokenFile(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", "/cfg")
	for in, want := range map[string]string{
		"https://Podide.Example.com":      "podide.example.com",
		"https://podide.example.com:443":  "podide.example.com",
		"https://podide.example.com:8443": "podide.example.com_8443",
		"http://[::1]:8080":               "__1_8080",
	} {
		u, err := ParseServer(in)
		if err != nil {
			t.Fatal(err)
		}
		got, err := TokenFile(u)
		if err != nil {
			t.Fatal(err)
		}
		if want := filepath.Join("/cfg", "podide", "tokens", want); got != want {
			t.Errorf("TokenFile(%s) = %s, want %s", in, got, want)
		}
	}
}

func TestTokenRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tokens", "host")
	if _, err := ReadToken(path); err == nil || !strings.Contains(err.Error(), "podide login") {
		t.Fatalf("missing token: err = %v", err)
	}
	if err := WriteToken(path, "secret"); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Errorf("mode = %v, want 0600", fi.Mode().Perm())
		}
	}
	got, err := ReadToken(path)
	if err != nil || got != "secret" {
		t.Fatalf("ReadToken = %q, %v", got, err)
	}
}

func TestParseHostAlias(t *testing.T) {
	for alias, want := range map[string]string{
		"podide--ws-1":       "ws-1",
		"Podide--WS-1":       "ws-1",
		"podide--a":          "a",
		"podide--":           "",
		"podide--ws--x":      "",
		"podide--ws-":        "",
		"other--ws":          "",
		"podide--ws/../x":    "",
		"podide--" + longLbl: "",
	} {
		got, err := ParseHostAlias(alias, "podide")
		if want == "" {
			if err == nil {
				t.Errorf("ParseHostAlias(%q) = %q, want error", alias, got)
			}
			continue
		}
		if err != nil || got != want {
			t.Errorf("ParseHostAlias(%q) = %q, %v; want %q", alias, got, err, want)
		}
	}
}

var longLbl = strings.Repeat("a", 64)

func TestValidAliasPrefix(t *testing.T) {
	for p, want := range map[string]bool{
		"podide": true, "corp.podide": true, "p1": true,
		"": false, "-p": false, "p-": false, "a--b": false, "Podide": false, "p_x": false,
	} {
		if got := ValidAliasPrefix(p); got != want {
			t.Errorf("ValidAliasPrefix(%q) = %v, want %v", p, got, want)
		}
	}
}

// fakeGateway answers the tunnel: refuse answers before the upgrade
// (status, body) until it returns status 0, then it echoes.
func fakeGateway(t *testing.T, refuse func(n int) (int, string)) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(calls.Add(1))
		if r.URL.Path != "/api/v1/workspaces/ws-1/ssh" || r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, `{"error":"bad request"}`, http.StatusBadRequest)
			return
		}
		if status, body := refuse(n); status != 0 {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = io.WriteString(w, body)
			return
		}
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		conn := websocket.NetConn(r.Context(), c, websocket.MessageBinary)
		_, _ = io.Copy(conn, conn)
		_ = conn.Close()
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func proxyOpts(t *testing.T, server string) ProxyOptions {
	t.Helper()
	tf := filepath.Join(t.TempDir(), "token")
	if err := WriteToken(tf, "tok"); err != nil {
		t.Fatal(err)
	}
	return ProxyOptions{Server: server, TokenFile: tf, StartWait: 5 * time.Second, RetryEvery: 10 * time.Millisecond}
}

func TestProxyRelaysBothWays(t *testing.T) {
	srv, _ := fakeGateway(t, func(int) (int, string) { return 0, "" })
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Proxy(ctx, inR, outW, "ws-1", proxyOpts(t, srv.URL)) }()
	if _, err := inW.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(outR, buf); err != nil || string(buf) != "ping" {
		t.Fatalf("echo = %q, %v", buf, err)
	}
	_ = inW.Close()
	go func() { _, _ = io.Copy(io.Discard, outR) }()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestProxyWaitsForStartingWorkspace(t *testing.T) {
	srv, calls := fakeGateway(t, func(n int) (int, string) {
		switch n {
		case 1:
			return http.StatusConflict, `{"error":"workspace ws-1 is starting","code":"workspace-starting"}`
		case 2:
			return http.StatusBadGateway, `{"error":"cannot reach sshd"}`
		}
		return 0, ""
	})
	var progress bytes.Buffer
	opts := proxyOpts(t, srv.URL)
	opts.Progress = &progress
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := Proxy(ctx, strings.NewReader(""), io.Discard, "ws-1", opts); err != nil {
		t.Fatal(err)
	}
	if calls.Load() != 3 {
		t.Errorf("calls = %d, want 3", calls.Load())
	}
	if !strings.Contains(progress.String(), "starting") {
		t.Errorf("progress = %q", progress.String())
	}
}

func TestProxyRefused(t *testing.T) {
	srv, calls := fakeGateway(t, func(int) (int, string) {
		return http.StatusForbidden, "{\"error\":\"not yours\\u001b[2J\"}"
	})
	err := Proxy(context.Background(), strings.NewReader(""), io.Discard, "ws-1", proxyOpts(t, srv.URL))
	if err == nil || !strings.Contains(err.Error(), "(403): not yours[2J") {
		t.Fatalf("err = %v", err)
	}
	if calls.Load() != 1 {
		t.Errorf("a 403 was retried: calls = %d", calls.Load())
	}
}

func TestProxyRejectsBadWorkspace(t *testing.T) {
	if err := Proxy(context.Background(), nil, nil, "../x", ProxyOptions{Server: "https://x"}); err == nil {
		t.Fatal("want error")
	}
}

func TestQuoteCommand(t *testing.T) {
	for _, tc := range []struct {
		exe     string
		windows bool
		want    string
	}{
		{"/home/u/.local/bin/podide", false, "/home/u/.local/bin/podide"},
		{"/opt/my tools/podide", false, `"/opt/my tools/podide"`},
		{"/opt/100%/podide", false, "/opt/100%%/podide"},
		{`C:\Users\Jane Doe\podide.exe`, true, `"C:/Users/Jane Doe/podide.exe"`},
		{`/odd\path/podide`, false, "podide"},
		{`/odd"path/podide`, false, "podide"},
	} {
		if got := quoteCommand(tc.exe, tc.windows); got != tc.want {
			t.Errorf("quoteCommand(%q) = %q, want %q", tc.exe, got, tc.want)
		}
	}
}

func TestSSHBlock(t *testing.T) {
	got, err := SSHBlock("/bin/podide", "https://gw.example.com", "podide", "/t/tok")
	if err != nil {
		t.Fatal(err)
	}
	want := "Host podide--*\n" +
		"  ProxyCommand /bin/podide ssh-proxy --server https://gw.example.com --alias-prefix podide --token-file /t/tok --host-alias %n\n" +
		"  StrictHostKeyChecking accept-new\n" +
		"  UserKnownHostsFile ~/.ssh/known_hosts_podide\n" +
		"  ServerAliveInterval 30\n"
	if got != want {
		t.Errorf("block =\n%s\nwant\n%s", got, want)
	}
	if _, err := SSHBlock("podide", "https://x", "a--b", ""); err == nil {
		t.Error("invalid prefix accepted")
	}
	if _, err := SSHBlock("podide", "https://x", "p", "/my tokens/t"); err == nil {
		t.Error("token file with space accepted")
	}
}

func TestWriteSSHConfig(t *testing.T) {
	dir := t.TempDir()
	userCfg := filepath.Join(dir, "config")
	if err := os.WriteFile(userCfg, []byte("Host *\n  User me\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	blockA1, _ := SSHBlock("podide", "https://a", "podide", "")
	blockB, _ := SSHBlock("podide", "https://b", "b", "")
	blockA2, _ := SSHBlock("podide", "https://a2", "podide", "")

	added, err := WriteSSHConfig(dir, "podide", blockA1)
	if err != nil || !added {
		t.Fatalf("first write: added=%v err=%v", added, err)
	}
	if _, err := WriteSSHConfig(dir, "b", blockB); err != nil {
		t.Fatal(err)
	}
	added, err = WriteSSHConfig(dir, "podide", blockA2)
	if err != nil || added {
		t.Fatalf("rewrite: added=%v err=%v", added, err)
	}

	user, _ := os.ReadFile(userCfg)
	if want := "Include podide/config\n\nHost *\n  User me\n"; string(user) != want {
		t.Errorf("~/.ssh/config =\n%s", user)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(userCfg); fi.Mode().Perm() != 0o644 {
			t.Errorf("~/.ssh/config mode changed to %v", fi.Mode().Perm())
		}
	}
	got, _ := os.ReadFile(filepath.Join(dir, "podide", "config"))
	s := string(got)
	if strings.Contains(s, "https://a ") || !strings.Contains(s, "https://a2 ") || !strings.Contains(s, "https://b ") {
		t.Errorf("podide/config =\n%s", s)
	}
	if strings.Count(s, "# podide begin podide") != 1 || strings.Count(s, "# podide begin b") != 1 {
		t.Errorf("duplicate sections:\n%s", s)
	}
}

func TestEnsureIncludeRecognisesAbsolutePath(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config")
	if err := os.WriteFile(cfg, []byte("include ~/.ssh/podide/config\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	added, err := ensureInclude(cfg)
	if err != nil || added {
		t.Fatalf("added=%v err=%v", added, err)
	}
}
