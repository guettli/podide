// Package client holds the developer-machine side of podide: the gateway
// URL and token files, the ssh ProxyCommand and the ssh config it needs.
package client

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// EnvServer names the default gateway URL for every command.
const EnvServer = "PODIDE_SERVER"

// defaultPort is the port a URL may omit, per scheme.
var defaultPort = map[string]string{"https": "443", "http": "80"}

// ParseServer validates a gateway URL and returns it without a trailing
// slash. Tokens travel to it, so plain http is allowed only for loopback.
func ParseServer(server string) (*url.URL, error) {
	if strings.TrimSpace(server) == "" {
		return nil, fmt.Errorf("no server: pass --server or set $%s", EnvServer)
	}
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(server), "/"))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return nil, fmt.Errorf("server must be an http(s) URL, got %q", server)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("server URL %q must not contain user info, query or fragment", server)
	}
	if u.Scheme == "http" && !isLoopback(u.Hostname()) {
		return nil, fmt.Errorf("server %s: use https; plain http is only allowed for localhost", server)
	}
	return u, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// tokenName is the file name of a server's token: the host, lowercase, with
// a non-default port as _<port>; nothing in it is illegal on Windows.
func tokenName(u *url.URL) string {
	name := strings.ToLower(u.Hostname())
	if port := u.Port(); port != "" && port != defaultPort[u.Scheme] {
		name += "_" + port
	}
	return strings.ReplaceAll(name, ":", "_")
}

// configDir is $XDG_CONFIG_HOME/podide or ~/.config/podide, on every OS
// (os.UserConfigDir would be ~/Library/... on macOS), so the docs can name
// one path.
func configDir() (string, error) {
	dir := os.Getenv("XDG_CONFIG_HOME")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(home, ".config")
	}
	return filepath.Join(dir, "podide"), nil
}

// TokenFile is where `podide login` stores the token for server.
func TokenFile(u *url.URL) (string, error) {
	dir, err := configDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "tokens", tokenName(u)), nil
}

// ReadToken reads a token file.
func ReadToken(path string) (string, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("no token in %s: run podide login", path)
	}
	if err != nil {
		return "", fmt.Errorf("read token: %w", err)
	}
	t := strings.TrimSpace(string(b))
	if t == "" {
		return "", fmt.Errorf("token file %s is empty", path)
	}
	return t, nil
}

// WriteToken replaces a token file atomically, readable only by the user.
func WriteToken(path, token string) error {
	return writeFileAtomic(path, []byte(token+"\n"), 0o600)
}

// writeFileAtomic writes data next to path and renames it into place, so a
// reader never sees half a file.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
