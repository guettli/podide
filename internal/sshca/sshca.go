// Package sshca is podide's SSH certificate authority: the gateway signs
// developers' public keys, and workspace sshds trust only certificates
// whose principal is their owner's.
package sshca

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// CA signs user certificates.
type CA struct {
	signer ssh.Signer
	now    func() time.Time
}

// Load reads an OpenSSH private key (as `ssh-keygen -t ed25519 -f ca -N ""`
// writes it).
func Load(path string) (*CA, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s, err := ssh.ParsePrivateKey(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return New(s), nil
}

// New returns a CA that signs with s.
func New(s ssh.Signer) *CA { return &CA{signer: s, now: time.Now} }

// PublicKey is the CA key in authorized_keys format, for sshd's
// TrustedUserCAKeys.
func (c *CA) PublicKey() string {
	return string(ssh.MarshalAuthorizedKey(c.signer.PublicKey()))
}

// OwnerPrincipal is the certificate principal of an owner identity. The
// owner ("<issuer>#<subject>") has characters an AuthorizedPrincipalsFile
// line should not carry, so it is hashed.
func OwnerPrincipal(owner string) string {
	sum := sha256.Sum256([]byte(owner))
	return "podide-" + hex.EncodeToString(sum[:16])
}

// keyID names the owner in sshd's log: printable ASCII only (the display
// name comes from the IdP and could carry a newline to forge log lines),
// and short.
func keyID(owner, displayName string) string {
	clean := strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e {
			return -1
		}
		return r
	}, fmt.Sprintf("podide %s (%s)", displayName, owner))
	if len(clean) > 200 {
		clean = clean[:200]
	}
	return clean
}

// MinKeyBits is the smallest RSA key accepted.
const MinKeyBits = 3072

// CheckKey refuses keys too weak to certify.
func CheckKey(pub ssh.PublicKey) error {
	switch pub.Type() {
	case ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
		return nil
	case ssh.KeyAlgoRSA:
		ck, ok := pub.(ssh.CryptoPublicKey)
		if !ok {
			return errors.New("unreadable RSA key")
		}
		type bitLen interface{ Size() int }
		if k, ok := ck.CryptoPublicKey().(bitLen); ok && k.Size()*8 >= MinKeyBits {
			return nil
		}
		return fmt.Errorf("RSA keys need at least %d bits", MinKeyBits)
	}
	return fmt.Errorf("key type %s is not accepted; use ed25519", pub.Type())
}

// SignUser certifies pub for owner, valid for ttl (and five minutes back,
// for clock skew). The key ID names the owner for sshd's log.
func (c *CA) SignUser(pub ssh.PublicKey, owner, displayName string, ttl time.Duration) (*ssh.Certificate, error) {
	if err := CheckKey(pub); err != nil {
		return nil, err
	}
	serial := make([]byte, 8)
	if _, err := rand.Read(serial); err != nil {
		return nil, err
	}
	now := c.now()
	cert := &ssh.Certificate{
		Key:             pub,
		Serial:          binary.BigEndian.Uint64(serial),
		CertType:        ssh.UserCert,
		KeyId:           keyID(owner, displayName),
		ValidPrincipals: []string{OwnerPrincipal(owner)},
		ValidAfter:      uint64(now.Add(-5 * time.Minute).Unix()),
		ValidBefore:     uint64(now.Add(ttl).Unix()),
		Permissions: ssh.Permissions{Extensions: map[string]string{
			// What VS Code Remote-SSH and a terminal need; no X11.
			"permit-pty":              "",
			"permit-port-forwarding":  "",
			"permit-agent-forwarding": "",
			"permit-user-rc":          "",
		}},
	}
	if err := cert.SignCert(rand.Reader, c.signer); err != nil {
		return nil, err
	}
	return cert, nil
}
