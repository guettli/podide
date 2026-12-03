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

func TestPodideSSHD(t *testing.T) {
	if _, err := os.Stat("/usr/sbin/sshd"); err != nil {
		t.Skip("no /usr/sbin/sshd")
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("no ssh-keygen")
	}
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	_, caPriv, _ := ed25519.GenerateKey(rand.Reader)
	caSigner, _ := ssh.NewSignerFromKey(caPriv)
	ca := sshca.New(caSigner)

	home := t.TempDir()
	port := freePort(t)
	cmd := exec.Command(filepath.Join("src", "sshd", "podide-sshd"))
	cmd.Env = append(os.Environ(),
		"HOME="+home,
		"PODIDE_SSHD_PORT="+strconv.Itoa(port),
		"PODIDE_SSH_USER_CA="+ca.PublicKey(),
		"PODIDE_SSH_PRINCIPALS="+sshca.OwnerPrincipal("alice"),
		"PODIDE_SSHD_USER_FILE=/nonexistent",
		"PODIDE_TEST_SHOULD_NOT_LEAK=1",
		"WORKSPACE_VAR=visible",
	)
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
	dial := func(signer ssh.Signer) (*ssh.Client, error) {
		return ssh.Dial("tcp", addr, &ssh.ClientConfig{
			User: me.Username, Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 5 * time.Second,
		})
	}
	var c *ssh.Client
	for range 100 {
		if c, err = dial(certSigner(t, ca, "alice")); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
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
	out, err := sess.Output("echo $WORKSPACE_VAR:$PODIDE_TEST_SHOULD_NOT_LEAK")
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "visible:\n" {
		t.Errorf("session environment: %q", out)
	}
	_ = c.Close()

	// Bob's certificate (another principal) and a plain key are refused.
	if c, err := dial(certSigner(t, ca, "bob")); err == nil {
		_ = c.Close()
		t.Error("bob's certificate logged in")
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	plain, _ := ssh.NewSignerFromKey(priv)
	if c, err := dial(plain); err == nil {
		_ = c.Close()
		t.Error("a plain key logged in")
	}
	// A certificate from another CA is refused.
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	otherSigner, _ := ssh.NewSignerFromKey(otherPriv)
	if c, err := dial(certSigner(t, sshca.New(otherSigner), "alice")); err == nil {
		_ = c.Close()
		t.Error("a certificate from another CA logged in")
	}
}
