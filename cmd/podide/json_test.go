package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/guettli/podide/internal/client"
)

const testToken = "pdt_abcdefghijklmnopqrstuvwxyz"

// fakeGateway answers the API calls the CLI makes.
func fakeGateway(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/workspaces", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			http.Error(w, "no", http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`[
			{"name":"dev","environment":"debian","ready":true,"created":"2026-12-01T10:00:00Z","sshUser":"vscode","folder":"/home/vscode"},
			{"name":"Bad--Name","environment":"debian","ready":true,"created":"2026-12-01T10:00:00Z"},
			{"name":"other","environment":"debian","ready":false,"reason":"Pending\u001b[31m","created":"2026-12-01T11:00:00Z","sshUser":"root;x","folder":"/a/../b"}
		]`))
	})
	mux.HandleFunc("GET /api/v1/environments", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[{"name":"debian","description":"Debian","sshUser":"vscode"},{"name":"BAD NAME"}]`))
	})
	mux.HandleFunc("POST /api/v1/workspaces", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"name":"ws-abcdef","environment":"debian","ready":false,"created":"2026-12-01T10:00:00Z","sshUser":"vscode"}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// run returns stdout; it fails the test on an error or stderr output.
func run(t *testing.T, args ...string) string {
	t.Helper()
	var out, errOut bytes.Buffer
	cmd := newRootCmd()
	cmd.SetOut(&out)
	cmd.SetErr(&errOut)
	cmd.SetArgs(args)
	if err := cmd.Execute(); err != nil || errOut.Len() > 0 {
		t.Fatalf("%v: %v\nstdout:\n%s\nstderr:\n%s", args, err, out.String(), errOut.String())
	}
	return out.String()
}

func TestExitCodeSignIn(t *testing.T) {
	srv := fakeGateway(t)
	dir := t.TempDir()
	wrong := filepath.Join(dir, "wrong")
	if err := client.WriteToken(wrong, "pdt_wrongwrongwrongwrongwrong"); err != nil {
		t.Fatal(err)
	}
	for _, tokenFile := range []string{filepath.Join(dir, "missing"), wrong} {
		cmd := newRootCmd()
		cmd.SetOut(&bytes.Buffer{})
		cmd.SetErr(&bytes.Buffer{})
		cmd.SetArgs([]string{"workspace", "list", "--json", "--server", srv.URL, "--token-file", tokenFile})
		err := cmd.Execute()
		if code := exitCode(err); code != exitSignIn {
			t.Errorf("%s: exit %d (%v), want %d", tokenFile, code, err, exitSignIn)
		}
	}
	if code := exitCode(errors.New("other")); code != 1 {
		t.Errorf("other error: exit %d", code)
	}
}

func TestWorkspaceListJSON(t *testing.T) {
	srv := fakeGateway(t)
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := client.WriteToken(tokenFile, testToken); err != nil {
		t.Fatal(err)
	}
	var list []client.Workspace
	out := run(t, "workspace", "list", "--json", "--server", srv.URL, "--token-file", tokenFile)
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if len(list) != 2 || list[0].Name != "dev" || list[0].SSHUser != "vscode" || list[0].Folder != "/home/vscode" {
		t.Fatalf("list = %+v", list)
	}
	// Invalid values from the gateway are dropped, not passed on.
	if o := list[1]; o.Name != "other" || o.SSHUser != "" || o.Folder != "" || strings.ContainsRune(o.Reason, 0x1b) {
		t.Errorf("other = %+v", o)
	}

	u, _ := url.Parse(srv.URL)
	prefix := client.AliasPrefix(u) // 127.0.0.1-<port>
	table := run(t, "workspace", "list", "--server", srv.URL, "--token-file", tokenFile)
	if !strings.Contains(table, "vscode@"+prefix+"--dev") || !strings.Contains(table, " "+prefix+"--other") {
		t.Errorf("table:\n%s", table)
	}

	var envs []client.Environment
	out = run(t, "environments", "--json", "--server", srv.URL, "--token-file", tokenFile)
	if err := json.Unmarshal([]byte(out), &envs); err != nil || len(envs) != 1 || envs[0].SSHUser != "vscode" {
		t.Errorf("environments = %+v, %v\n%s", envs, err, out)
	}

	var w client.Workspace
	out = run(t, "workspace", "create", "-e", "debian", "--json", "--server", srv.URL, "--token-file", tokenFile)
	if err := json.Unmarshal([]byte(out), &w); err != nil || w.Name != "ws-abcdef" || w.SSHUser != "vscode" {
		t.Errorf("create = %+v, %v\n%s", w, err, out)
	}
	out = run(t, "workspace", "create", "-e", "debian", "--server", srv.URL, "--token-file", tokenFile)
	if !strings.Contains(out, "ssh vscode@"+prefix+"--ws-abcdef") {
		t.Errorf("create:\n%s", out)
	}
}

func TestLoginJSON(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/cli-login/start", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"deviceCode": "d", "userCode": "BCDF-GHJK", "verificationUrl": srv.URL + "/cli-login", "expiresIn": 60, "interval": 1,
		})
	})
	mux.HandleFunc("POST /api/v1/cli-login/poll", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "approved", "token": testToken, "name": "alice@example.com"})
	})
	srv = httptest.NewServer(mux)
	defer srv.Close()

	var stdout, stderr bytes.Buffer
	cmd := newRootCmd()
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs([]string{"login", "--json", "--server", srv.URL, "--alias-prefix", "gw.example", "--client", "VS Code"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("%v\n%s", err, stderr.String())
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("stdout:\n%s", stdout.String())
	}
	var code struct{ VerificationURL, UserCode string }
	if err := json.Unmarshal([]byte(lines[0]), &code); err != nil || code.UserCode != "BCDF-GHJK" || code.VerificationURL != srv.URL+"/cli-login" {
		t.Errorf("first line %q: %+v %v", lines[0], code, err)
	}
	var res loginResult
	if err := json.Unmarshal([]byte(lines[1]), &res); err != nil || res.Name != "alice@example.com" || res.AliasPrefix != "gw.example" || res.TokenFile == "" {
		t.Errorf("second line %q: %+v %v", lines[1], res, err)
	}
	if tok, err := client.ReadToken(res.TokenFile); err != nil || tok != testToken {
		t.Errorf("token %q %v", tok, err)
	}
	if !strings.Contains(stderr.String(), "Signed in as alice@example.com") {
		t.Errorf("stderr:\n%s", stderr.String())
	}
}
