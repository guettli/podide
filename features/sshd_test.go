// Package features holds podide's devcontainer features; this test runs the
// sshd launcher with the real OpenSSH sshd.
package features

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/guettli/podide/internal/sshca"
)

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	return ln.Addr().(*net.TCPAddr).Port
}

func certSigner(t *testing.T, ca *sshca.CA, owner string) ssh.Signer {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromKey(priv)
	cert, err := ca.SignUser(s.PublicKey(), owner, owner, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := ssh.NewCertSigner(cert, s)
	if err != nil {
		t.Fatal(err)
	}
	return cs
}

// needSSHD skips without OpenSSH, except in CI, which installs it: there a
// silently skipped test would hide a broken launcher.
func needSSHD(t *testing.T) {
	t.Helper()
	_, errSSHD := os.Stat("/usr/sbin/sshd")
	_, errKeygen := exec.LookPath("ssh-keygen")
	if errSSHD == nil && errKeygen == nil {
		return
	}
	if os.Getenv("CI") != "" {
		t.Fatal("CI must install openssh-server for this test")
	}
	t.Skip("no /usr/sbin/sshd or ssh-keygen")
}

// startLauncher runs podide-sshd with env added and returns its address.
func startLauncher(t *testing.T, env ...string) string {
	t.Helper()
	port := freePort(t)
	cmd := exec.Command(filepath.Join("src", "sshd", "podide-sshd"))
	cmd.Env = append(os.Environ(), append([]string{
		"HOME=" + t.TempDir(),
		"PODIDE_SSHD_PORT=" + strconv.Itoa(port),
		"PODIDE_SSHD_USER_FILE=/nonexistent",
	}, env...)...)
	var logs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &logs, &logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("sshd log:\n%s", logs.String())
		}
	})
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	for range 100 {
		if c, err := net.Dial("tcp", addr); err == nil {
			_ = c.Close()
			return addr
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("sshd did not start:\n%s", logs.String())
	return ""
}

func dialAs(t *testing.T, addr string, signer ssh.Signer) (*ssh.Client, error) {
	t.Helper()
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	return ssh.Dial("tcp", addr, &ssh.ClientConfig{
		User: me.Username, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
	})
}

// refused asserts that signer cannot log in: an authentication failure,
// not some other error such as a dead sshd.
func refused(t *testing.T, addr string, signer ssh.Signer, what string) {
	t.Helper()
	c, err := dialAs(t, addr, signer)
	if err == nil {
		_ = c.Close()
		t.Errorf("%s logged in", what)
		return
	}
	if !strings.Contains(err.Error(), "unable to authenticate") {
		t.Errorf("%s: %v, want an authentication failure", what, err)
	}
}

func newCA() *sshca.CA {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromKey(priv)
	return sshca.New(s)
}

func TestPodideSSHD(t *testing.T) {
	needSSHD(t)
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	ca := newCA()
	addr := startLauncher(t,
		"PODIDE_SSH_USER_CA="+ca.PublicKey(),
		"PODIDE_SSH_PRINCIPALS="+sshca.OwnerPrincipal("alice"),
		"PODIDE_TEST_SHOULD_NOT_LEAK=1",
		"WORKSPACE_VAR=visible",
		"SSH_AUTH_SOCK=/stale/agent",
	)
	c, err := dialAs(t, addr, certSigner(t, ca, "alice"))
	if err != nil {
		t.Fatalf("alice cannot log in: %v", err)
	}
	if v := string(c.ServerVersion()); !bytes.Contains([]byte(v), []byte("podide-user="+me.Username)) {
		t.Errorf("banner = %q", v)
	}
	sess, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	out, err := sess.Output("echo $WORKSPACE_VAR:$PODIDE_TEST_SHOULD_NOT_LEAK:$SSH_AUTH_SOCK")
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "visible::\n" {
		t.Errorf("session environment: %q", out)
	}
	_ = c.Close()

	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	plain, _ := ssh.NewSignerFromKey(priv)
	refused(t, addr, certSigner(t, ca, "bob"), "bob's certificate")
	refused(t, addr, plain, "a plain key")
	refused(t, addr, certSigner(t, newCA(), "alice"), "a certificate from another CA")
	// sshd is still there for alice.
	c, err = dialAs(t, addr, certSigner(t, ca, "alice"))
	if err != nil {
		t.Fatalf("alice again: %v", err)
	}
	_ = c.Close()
}

// TestPodideSSHDWithoutPrincipals: no principals, nobody gets in.
func TestPodideSSHDWithoutPrincipals(t *testing.T) {
	needSSHD(t)
	ca := newCA()
	addr := startLauncher(t, "PODIDE_SSH_USER_CA="+ca.PublicKey(), "PODIDE_SSH_PRINCIPALS=")
	refused(t, addr, certSigner(t, ca, "alice"), "alice without principals")
}

// TestPodideSSHDPrincipalList: several principals, separated by spaces,
// tabs or newlines; junk entries are dropped.
func TestPodideSSHDPrincipalList(t *testing.T) {
	needSSHD(t)
	ca := newCA()
	addr := startLauncher(t, "PODIDE_SSH_USER_CA="+ca.PublicKey(),
		"PODIDE_SSH_PRINCIPALS="+sshca.OwnerPrincipal("alice")+"\t"+`command="x"`+"\n"+sshca.OwnerPrincipal("bob"))
	for _, who := range []string{"alice", "bob"} {
		c, err := dialAs(t, addr, certSigner(t, ca, who))
		if err != nil {
			t.Errorf("%s: %v", who, err)
			continue
		}
		_ = c.Close()
	}
	refused(t, addr, certSigner(t, ca, "carol"), "carol")
}

func TestPodideSSHDRejectsInvalidCA(t *testing.T) {
	needSSHD(t)
	cmd := exec.Command(filepath.Join("src", "sshd", "podide-sshd"))
	cmd.Env = append(os.Environ(),
		"HOME="+t.TempDir(),
		"PODIDE_SSHD_PORT="+strconv.Itoa(freePort(t)),
		"PODIDE_SSHD_USER_FILE=/nonexistent",
		"PODIDE_SSH_USER_CA=REPLACE with the gateway's user CA public key",
		"PODIDE_SSH_PRINCIPALS=podide-x",
	)
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "not an SSH public key") {
		t.Errorf("err = %v, output:\n%s", err, out)
	}
}
