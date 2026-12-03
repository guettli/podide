package client

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
// PATH. ssh_config treats '\' as an escape and '%' as a token, so the path
// uses '/' (Windows accepts it), doubles '%' and is quoted when it has a
// space. It is "podide" when the path cannot be expressed.
func SelfCommand() string {
	exe, err := os.Executable()
	if err != nil {
		return "podide"
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	return quoteCommand(exe, runtime.GOOS == "windows")
}

func quoteCommand(exe string, windows bool) string {
	if windows {
		exe = strings.ReplaceAll(exe, `\`, "/")
	}
	if strings.ContainsAny(exe, "\"'\\\n\r") {
		return "podide"
	}
	exe = strings.ReplaceAll(exe, "%", "%%")
	if strings.ContainsAny(exe, " \t") {
		return `"` + exe + `"`
	}
	return exe
}

// SSHBlock is the ssh config block that sends every <prefix>--* alias
// through `podide ssh-proxy` to server. command names the podide binary.
func SSHBlock(command, server, prefix, tokenFile string) (string, error) {
	if !ValidAliasPrefix(prefix) {
		return "", fmt.Errorf("invalid alias prefix %q", prefix)
	}
	extra := ""
	if tokenFile != "" {
		t := strings.ReplaceAll(filepath.ToSlash(tokenFile), "%", "%%")
		if strings.ContainsAny(t, " \t\"'\\\n\r") {
			return "", fmt.Errorf("token file path %q cannot go into ssh config (space, quote or backslash)", tokenFile)
		}
		extra = " --token-file " + t
	}
	return "Host " + prefix + "--*\n" +
		"  ProxyCommand " + command + " ssh-proxy --server " + server + " --alias-prefix " + prefix + extra + " --host-alias %n\n" +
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
	if err := writeFileAtomic(file, replaceSection(old, prefix, block), 0o600); err != nil {
		return false, err
	}
	return ensureInclude(filepath.Join(sshDir, "config"))
}

// replaceSection drops prefix's marked section from data and appends the
// new one.
func replaceSection(data []byte, prefix, block string) []byte {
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
	body := strings.TrimRight(out.String(), "\n")
	if body != "" {
		body += "\n\n"
	}
	return []byte(body + begin + "\n" + block + end + "\n")
}

// ensureInclude prepends the Include line to the user's ssh config unless
// a line already includes podide/config.
func ensureInclude(path string) (bool, error) {
	data, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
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
