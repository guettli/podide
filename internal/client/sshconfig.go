package client

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

// The ssh config podide manages: one block per server in
// ~/.ssh/podide/config, pulled in by an Include line at the top of
// ~/.ssh/config (relative Include paths are relative to ~/.ssh, on Windows
// too). At the top, so podide's blocks win over a broad "Host *" below.
const (
	includeTarget = "podide/config"
	includeLine   = "Include " + includeTarget
)

// SelfCommand is how a ProxyCommand names the running binary: its absolute
// path, since an IDE started from the desktop often lacks ~/.local/bin in
// PATH.
func SelfCommand() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("find the podide binary: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	return quotePath(exe, runtime.GOOS == "windows")
}

// safePathRE is what a path in the ProxyCommand may contain. ssh hands the
// command to a shell (or cmd.exe on Windows) and expands '%' in it, so
// anything a shell or ssh would interpret is refused rather than escaped.
var safePathRE = regexp.MustCompile(`^[A-Za-z0-9/._~:+@ -]+$`)

// quotePath makes path safe for a ProxyCommand: '/' instead of '\' on
// Windows (ssh_config treats '\' as an escape; Windows accepts '/'), and
// double quotes when it has a space, always on Windows.
func quotePath(path string, windows bool) (string, error) {
	if windows {
		path = strings.ReplaceAll(path, `\`, "/")
	}
	if !safePathRE.MatchString(path) {
		return "", fmt.Errorf("path %q has characters that cannot go into ssh config; move it to a plain path", path)
	}
	if windows || strings.Contains(path, " ") {
		return `"` + path + `"`, nil
	}
	return path, nil
}

// SSHBlock is the ssh config block that sends every <prefix>--* alias
// through `podide ssh-proxy` to server. command is the podide binary as
// SelfCommand returns it; tokenFile is "" or an absolute path.
func SSHBlock(command, server, prefix, tokenFile string) (string, error) {
	if !ValidAliasPrefix(prefix) {
		return "", fmt.Errorf("invalid alias prefix %q", prefix)
	}
	u, err := ParseServer(server)
	if err != nil {
		return "", err
	}
	extra := ""
	if tokenFile != "" {
		t, err := quotePath(tokenFile, runtime.GOOS == "windows")
		if err != nil {
			return "", fmt.Errorf("token file: %w", err)
		}
		extra = " --token-file " + t
	}
	return "Host " + prefix + "--*\n" +
		"  ProxyCommand " + command + " ssh-proxy --server " + u.String() + " --alias-prefix " + prefix + extra + " --host-alias %n\n" +
		"  StrictHostKeyChecking accept-new\n" +
		"  UserKnownHostsFile ~/.ssh/known_hosts_podide\n" +
		"  ServerAliveInterval 30\n", nil
}

// markers delimit one server's block in ~/.ssh/podide/config.
func markers(prefix string) (begin, end string) {
	return "# podide begin " + prefix, "# podide end " + prefix
}

// WriteSSHConfig puts block for prefix into sshDir/podide/config, replacing
// an earlier block of the same prefix, and makes sure sshDir/config
// includes that file. It reports whether it added the Include line.
func WriteSSHConfig(sshDir, prefix, block string) (addedInclude bool, err error) {
	file := filepath.Join(sshDir, filepath.FromSlash(includeTarget))
	old, err := os.ReadFile(file)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	data, err := replaceSection(old, prefix, block)
	if err != nil {
		return false, fmt.Errorf("%s: %w", file, err)
	}
	if err := writeFileAtomic(file, data, 0o600); err != nil {
		return false, err
	}
	return ensureInclude(filepath.Join(sshDir, "config"))
}

// replaceSection drops prefix's marked section from data and appends the
// new one. A begin marker without its end is an error: guessing where the
// section ends could drop other blocks.
func replaceSection(data []byte, prefix, block string) ([]byte, error) {
	begin, end := markers(prefix)
	var out bytes.Buffer
	skip := false
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.TrimSpace(line) == begin:
			skip = true
		case skip && strings.TrimSpace(line) == end:
			skip = false
		case !skip:
			out.WriteString(line + "\n")
		}
	}
	if skip {
		return nil, fmt.Errorf("%q has no matching %q; fix the file by hand", begin, end)
	}
	body := strings.TrimRight(out.String(), "\n")
	if body != "" {
		body += "\n\n"
	}
	return []byte(body + begin + "\n" + block + end + "\n"), nil
}

// ensureInclude prepends the Include line to the user's ssh config unless
// it already includes podide/config before its first Host or Match line
// (an Include inside a block applies only to that block).
func ensureInclude(path string) (bool, error) {
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		f := strings.Fields(strings.ReplaceAll(sc.Text(), "=", " "))
		if len(f) > 0 && (strings.EqualFold(f[0], "Host") || strings.EqualFold(f[0], "Match")) {
			break
		}
		if len(f) >= 2 && strings.EqualFold(f[0], "Include") {
			for _, arg := range f[1:] {
				arg = filepath.ToSlash(arg)
				if arg == includeTarget || strings.HasSuffix(arg, "/.ssh/"+includeTarget) {
					return false, nil
				}
			}
		}
	}
	mode := os.FileMode(0o600)
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
	}
	return true, writeFileAtomic(path, append([]byte(includeLine+"\n\n"), data...), mode)
}
