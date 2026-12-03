package sshca

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func newCA(t *testing.T) *CA {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return New(s)
}

func TestSignUser(t *testing.T) {
	ca := newCA(t)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sp, _ := ssh.NewPublicKey(pub)
	cert, err := ca.SignUser(sp, "https://idp#alice", "alice@example.com", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	checker := &ssh.CertChecker{IsUserAuthority: func(k ssh.PublicKey) bool {
		return string(k.Marshal()) == string(ca.signer.PublicKey().Marshal())
	}}
	if err := checker.CheckCert(OwnerPrincipal("https://idp#alice"), cert); err != nil {
		t.Fatalf("own principal: %v", err)
	}
	if err := checker.CheckCert(OwnerPrincipal("https://idp#bob"), cert); err == nil {
		t.Fatal("certificate valid for another owner")
	}
	if _, ok := cert.Extensions["permit-X11-forwarding"]; ok {
		t.Error("X11 permitted")
	}
	if !strings.HasPrefix(ca.PublicKey(), "ssh-ed25519 ") {
		t.Errorf("CA public key = %q", ca.PublicKey())
	}
}

func TestSignUserRejectsWeakKeys(t *testing.T) {
	ca := newCA(t)
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	sp, _ := ssh.NewPublicKey(&k.PublicKey)
	if _, err := ca.SignUser(sp, "o", "n", time.Hour); err == nil {
		t.Fatal("2048-bit RSA accepted")
	}
}

func TestOwnerPrincipal(t *testing.T) {
	p := OwnerPrincipal("https://idp#alice")
	if !strings.HasPrefix(p, "podide-") || len(p) != len("podide-")+32 || strings.ContainsAny(p, " #:/") {
		t.Errorf("principal = %q", p)
	}
	if p == OwnerPrincipal("https://idp#bob") {
		t.Error("principals collide")
	}
}

func TestKeyIDIsPrintable(t *testing.T) {
	id := keyID("https://idp#a", "evil\nAccepted publickey for root")
	if strings.ContainsAny(id, "\n\r") || len(id) > 200 {
		t.Fatalf("key ID = %q", id)
	}
}
