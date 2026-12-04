package client

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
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
		{"https://gw.example.com/podide", "https://gw.example.com/podide", true},
		{"https://[::1]:8443", "https://[::1]:8443", true},
		{"https://gw/$(touch$IFS/x)", "", false},
		{"https://gw/a%20b", "", false},
		{"https://gw/a;b", "", false},
		{"https://gw/a&b", "", false},
		{"https://g;w", "", false},
		{"https://gw/a b", "", false},
		{"https://gw?", "", false},
		{"https:gw", "", false},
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
		"Podide--WS-1":       "",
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

func TestQuotePath(t *testing.T) {
	for _, tc := range []struct {
		path    string
		windows bool
		want    string // "" means error
	}{
		{"/home/u/.local/bin/podide", false, "/home/u/.local/bin/podide"},
		{"/opt/my tools/podide", false, `"/opt/my tools/podide"`},
		{`C:\Users\Jane Doe\podide.exe`, true, `"C:/Users/Jane Doe/podide.exe"`},
		{`C:\bin\podide.exe`, true, `C:/bin/podide.exe`},
		{`C:\Users\Jürgen\AppData\Roaming\Code\podide.exe`, true, `C:/Users/Jürgen/AppData/Roaming/Code/podide.exe`},
		{"/home/łukasz/.config/podide/id_ed25519", false, "/home/łukasz/.config/podide/id_ed25519"},
		{"/tmp/a\u200bb/podide", false, ""},
		{"/opt/100%/podide", false, ""},
		{"/tmp/$(id)/podide", false, ""},
		{"/tmp/`id`/podide", false, ""},
		{"/tmp/a;b/podide", false, ""},
		{`/odd\path/podide`, false, ""},
		{`/odd"path/podide`, false, ""},
	} {
		got, err := quotePath(tc.path, tc.windows)
		if tc.want == "" {
			if err == nil {
				t.Errorf("quotePath(%q) = %q, want error", tc.path, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("quotePath(%q) = %q, %v; want %q", tc.path, got, err, tc.want)
		}
	}
}

func TestSSHBlock(t *testing.T) {
	got, err := block4("/bin/podide", "https://gw.example.com", "podide", "/t/tok")
	if err != nil {
		t.Fatal(err)
	}
	want := "Match host podide--* exec \"/bin/podide ssh-cert --server https://gw.example.com --token-file /t/tok\"\n" +
		"Host podide--*\n" +
		"  ProxyCommand /bin/podide ssh-proxy --server https://gw.example.com --alias-prefix podide --token-file /t/tok --host-alias %n\n" +
		"  IdentityFile /k/id_ed25519\n" +
		"  CertificateFile /k/certs/gw-cert.pub\n" +
		"  IdentitiesOnly yes\n" +
		"  StrictHostKeyChecking accept-new\n" +
		"  UserKnownHostsFile ~/.ssh/known_hosts_podide\n" +
		"  ServerAliveInterval 30\n"
	if got != want {
		t.Errorf("block =\n%s\nwant\n%s", got, want)
	}
	if _, err := block4("podide", "https://x", "a--b", ""); err == nil {
		t.Error("invalid prefix accepted")
	}
	if _, err := block4("podide", "https://x", "p", "/tmp/$(id)"); err == nil {
		t.Error("token file with $( accepted")
	}
	if _, err := block4("podide", "https://gw/$(id)", "p", ""); err == nil {
		t.Error("server with $( accepted")
	}
}

func TestWriteSSHConfig(t *testing.T) {
	dir := t.TempDir()
	userCfg := filepath.Join(dir, "config")
	if err := os.WriteFile(userCfg, []byte("Host *\n  User me\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	blockA1, _ := block4("podide", "https://a", "podide", "")
	blockB, _ := block4("podide", "https://b", "b", "")
	blockA2, _ := block4("podide", "https://a2", "podide", "")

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

func TestWriteSSHConfigFollowsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	dir := t.TempDir()
	dotfiles := filepath.Join(dir, "dotfiles", "sshconfig")
	if err := os.MkdirAll(filepath.Dir(dotfiles), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dotfiles, []byte("Host *\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sshDir := filepath.Join(dir, "ssh")
	if err := os.MkdirAll(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(sshDir, "config")
	if err := os.Symlink(dotfiles, link); err != nil {
		t.Fatal(err)
	}
	block, _ := block4("podide", "https://a", "podide", "")
	if _, err := WriteSSHConfig(sshDir, "podide", block); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("~/.ssh/config is no longer a symlink: %v", err)
	}
	got, _ := os.ReadFile(dotfiles)
	if !strings.HasPrefix(string(got), includeLine) {
		t.Errorf("link target =\n%s", got)
	}
}

func TestReplaceSectionUnterminated(t *testing.T) {
	old := []byte("# podide begin podide\nHost podide--*\n# podide begin b\nHost b--*\n# podide end b\n")
	if _, err := replaceSection(old, "podide", "x\n"); err == nil {
		t.Fatal("want error for a begin marker without end")
	}
}

func TestEnsureIncludeInsideHostBlockDoesNotCount(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(cfg, []byte("Host x\n  Include podide/config\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	added, err := ensureInclude(cfg)
	if err != nil || !added {
		t.Fatalf("added=%v err=%v", added, err)
	}
}

func TestProxyReportsGatewayClose(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		_ = c.Close(websocket.StatusInternalError, "cannot reach sshd\x1b[2J")
	}))
	defer srv.Close()
	inR, inW := io.Pipe()
	defer func() { _ = inW.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err := Proxy(ctx, inR, io.Discard, "ws-1", proxyOpts(t, srv.URL))
	if err == nil || !strings.Contains(err.Error(), "(1011): cannot reach sshd[2J") {
		t.Fatalf("err = %v", err)
	}
}

func TestProxyRefusesRedirect(t *testing.T) {
	var followed atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/elsewhere" {
			followed.Store(true)
			return
		}
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	}))
	defer srv.Close()
	err := Proxy(context.Background(), strings.NewReader(""), io.Discard, "ws-1", proxyOpts(t, srv.URL))
	if err == nil || followed.Load() {
		t.Fatalf("redirect followed=%v err=%v", followed.Load(), err)
	}
}

func TestDialErrorSanitisesStatus(t *testing.T) {
	resp := &http.Response{StatusCode: http.StatusForbidden, Status: "403 Forbidden \x1b]0;pwned\x07\u202e"}
	_, err := dialError(resp, nil)
	if strings.ContainsAny(err.Error(), "\x1b\x07\u202e") {
		t.Fatalf("err = %q", err)
	}
}

// TestSSHParsesBlock runs the generated block through OpenSSH's own parser.
func TestSSHParsesBlock(t *testing.T) {
	sshPath, err := exec.LookPath("ssh")
	if err != nil || runtime.GOOS == "windows" {
		t.Skip("needs OpenSSH and a POSIX shell")
	}
	// A stand-in for podide at a path with a space: ssh must run it (Match
	// exec) with the right arguments while reading the config.
	dir := filepath.Join(t.TempDir(), "my tools")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	tool := filepath.Join(dir, "podide")
	ran := filepath.Join(dir, "ran")
	if err := os.WriteFile(tool, []byte("#!/bin/sh\necho \"$@\" > '"+ran+"'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	command, err := quotePath(tool, false)
	if err != nil {
		t.Fatal(err)
	}
	block, err := block4(command, "https://gw.example.com:8443/podide", "podide", "/t/tok")
	if err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(cfg, []byte(block), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(sshPath, "-G", "-F", cfg, "vscode@podide--ws-1").CombinedOutput()
	if err != nil {
		t.Fatalf("ssh -G: %v\n%s", err, out)
	}
	for _, want := range []string{
		"proxycommand " + command + " ssh-proxy --server https://gw.example.com:8443/podide --alias-prefix podide --token-file /t/tok --host-alias %n",
		"certificatefile /k/certs/gw-cert.pub",
		"identitiesonly yes",
	} {
		if !strings.Contains(string(out), want+"\n") {
			t.Errorf("ssh -G output lacks\n%s", want)
		}
	}
	got, err := os.ReadFile(ran)
	if err != nil {
		t.Fatalf("Match exec did not run the tool: %v", err)
	}
	if want := "ssh-cert --server https://gw.example.com:8443/podide --token-file /t/tok\n"; string(got) != want {
		t.Errorf("tool ran with %q, want %q", got, want)
	}
	// Another host must not run it.
	_ = os.Remove(ran)
	if _, err := exec.Command(sshPath, "-G", "-F", cfg, "other-host").CombinedOutput(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(ran); err == nil {
		t.Error("Match exec ran for a host outside the prefix")
	}
}

// block4 builds a block with fixed key and certificate paths.
func block4(command, server, prefix, tokenFile string) (string, error) {
	return SSHBlock(BlockOptions{Command: command, Server: server, Prefix: prefix, TokenFile: tokenFile,
		KeyFile: "/k/id_ed25519", CertFile: "/k/certs/gw-cert.pub"})
}

func TestLoginChecksStartAnswer(t *testing.T) {
	for name, tc := range map[string]struct{ url, code, want string }{
		"foreign url":  {"https://evil.example/cli-login", "BCDF-GHJK", "outside"},
		"userinfo url": {"{{srv}}@evil.example/cli-login", "BCDF-GHJK", "outside"},
		"bad code":     {"{{srv}}/cli-login", "<script>", "invalid login code"},
		"other port":   {"http://127.0.0.1:1/cli-login", "BCDF-GHJK", "outside"},
	} {
		t.Run(name, func(t *testing.T) {
			var srv *httptest.Server
			srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"deviceCode": "d", "userCode": tc.code, "expiresIn": 60, "interval": 1,
					"verificationUrl": strings.ReplaceAll(tc.url, "{{srv}}", srv.URL),
				})
			}))
			defer srv.Close()
			called := false
			_, err := Login(context.Background(), io.Discard, LoginOptions{
				Server: srv.URL, TokenFile: filepath.Join(t.TempDir(), "t"),
				OnCode: func(string, string) { called = true },
			})
			if err == nil || !strings.Contains(err.Error(), tc.want) || called {
				t.Errorf("err = %v, OnCode called = %v", err, called)
			}
		})
	}
}

func TestSameOrigin(t *testing.T) {
	for server, cases := range map[string]map[string]bool{
		"https://podide.example.com": {
			"https://podide.example.com/cli-login":     true,
			"https://PODIDE.example.com:443/cli-login": true,
			"HTTPS://podide.example.com/cli-login":     true,
			"http://podide.example.com/cli-login":      false,
			"https://podide.example.com:8443/x":        false,
			"https://evil.example/cli-login":           false,
			"https://u@podide.example.com/cli-login":   false,
		},
		"https://Podide.Example.com:443": {"https://podide.example.com/cli-login": true},
		"http://127.0.0.1:8080":          {"http://127.0.0.1:8080/cli-login": true, "http://127.0.0.1/cli-login": false},
	} {
		su, err := url.Parse(server)
		if err != nil {
			t.Fatal(err)
		}
		for raw, want := range cases {
			got, err := sameOrigin(su, raw)
			if (err == nil) != want {
				t.Errorf("sameOrigin(%s, %s) = %q, %v; want ok=%v", server, raw, got, err, want)
			}
		}
	}
}

// TestAliasPrefix uses the vectors of the extension's names.test.ts: both
// must derive the same prefix, or links from the gateway page would not
// match the ssh config.
func TestAliasPrefix(t *testing.T) {
	for server, want := range map[string]string{
		"https://podide.example.com":         "podide.example.com",
		"https://Podide.Example.com:443/":    "podide.example.com",
		"https://podide.example.com:8443":    "podide.example.com-8443",
		"http://localhost:8080":              "localhost-8080",
		"https://podide.example.com/gw":      "podide-80d949a20630",
		"https://xn--bcher-kva.example":      "podide-edcf346bca2d",
		"http://[::1]:8080":                  "podide-23f440d84221",
		"https://podide.example.com:8443/gw": "podide-ecc5a5b98504",
	} {
		u, err := ParseServer(server)
		if err != nil {
			t.Fatal(err)
		}
		if got := AliasPrefix(u); got != want {
			t.Errorf("AliasPrefix(%s) = %s, want %s", server, got, want)
		}
	}
}
