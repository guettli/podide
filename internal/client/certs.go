package client

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// KeyFile is podide's own SSH key. podide does not touch the user's keys:
// the gateway certifies this one, and the ssh config offers only it to
// workspaces (IdentitiesOnly).
func KeyFile() (string, error) {
	dir, err := configDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "id_ed25519"), nil
}

// CertFile is where the certificate for server's workspaces is kept.
func CertFile(u *url.URL) (string, error) {
	dir, err := configDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "certs", tokenName(u)+"-cert.pub"), nil
}

// EnsureKey returns the public key of keyFile, creating an ed25519 key
// there first if there is none. Concurrent calls (VS Code opens several
// connections at once) agree on one key: the private key is put in place
// only if none exists yet, and the .pub file is always rewritten from the
// private key when it differs.
func EnsureKey(keyFile string) (ssh.PublicKey, error) {
	b, err := os.ReadFile(keyFile)
	if errors.Is(err, os.ErrNotExist) {
		if err := createKey(keyFile); err != nil {
			return nil, err
		}
		b, err = os.ReadFile(keyFile)
	}
	if err != nil {
		return nil, err
	}
	s, err := ssh.ParsePrivateKey(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", keyFile, err)
	}
	pub := s.PublicKey()
	want := ssh.MarshalAuthorizedKey(pub)
	if have, err := os.ReadFile(keyFile + ".pub"); err != nil || !samePublicKey(have, pub) {
		if err := writeFileAtomic(keyFile+".pub", want, 0o644); err != nil {
			return nil, err
		}
	}
	return pub, nil
}

func samePublicKey(line []byte, pub ssh.PublicKey) bool {
	k, _, _, _, err := ssh.ParseAuthorizedKey(line)
	return err == nil && string(k.Marshal()) == string(pub.Marshal())
}

// createKey writes a new private key to keyFile unless one appeared
// meanwhile: the key is written to a temporary file and hard-linked into
// place, which fails if keyFile exists.
func createKey(keyFile string) error {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	host, _ := os.Hostname()
	block, err := ssh.MarshalPrivateKey(priv, "podide@"+host)
	if err != nil {
		return err
	}
	dir := filepath.Dir(keyFile)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".id-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(pem.EncodeToMemory(block)); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Link(tmp.Name(), keyFile); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return nil
}

// ErrNoToken means there is no token to fetch a certificate with.
var ErrNoToken = errors.New("no token: run podide login")

// CertOptions configure RefreshCert.
type CertOptions struct {
	Server    string
	TokenFile string // "" means TokenFile(Server)
	KeyFile   string // "" means KeyFile()
	CertFile  string // "" means CertFile(Server)
	// MinValid: a certificate valid for longer than this is kept.
	MinValid time.Duration
	// Force fetches a new certificate even if the current one is valid.
	Force bool
	HTTP  *http.Client
	Now   func() time.Time
}

// RefreshCert makes sure the certificate for the key is valid for at least
// MinValid, fetching a new one from the gateway otherwise. It reports
// whether it fetched one.
func RefreshCert(ctx context.Context, opts CertOptions) (bool, error) {
	u, err := ParseServer(opts.Server)
	if err != nil {
		return false, err
	}
	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	if opts.TokenFile == "" {
		if opts.TokenFile, err = TokenFile(u); err != nil {
			return false, err
		}
	}
	if opts.KeyFile == "" {
		if opts.KeyFile, err = KeyFile(); err != nil {
			return false, err
		}
	}
	if opts.CertFile == "" {
		if opts.CertFile, err = CertFile(u); err != nil {
			return false, err
		}
	}
	pub, err := EnsureKey(opts.KeyFile)
	if err != nil {
		return false, err
	}
	if !opts.Force && certValid(opts.CertFile, pub, now().Add(opts.MinValid)) {
		return false, nil
	}
	if _, err := os.Stat(opts.TokenFile); errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("%w (%s is missing)", ErrNoToken, opts.TokenFile)
	}
	token, err := ReadToken(opts.TokenFile)
	if err != nil {
		return false, err
	}
	hc := opts.HTTP
	if hc == nil {
		// Short: ssh waits for this before it connects.
		hc = &http.Client{Timeout: 10 * time.Second, CheckRedirect: noRedirects.CheckRedirect}
	}
	var resp struct {
		Certificate string `json:"certificate"`
	}
	body := map[string]string{"publicKey": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))}
	if err := postJSONAuth(ctx, hc, u.String()+"/api/v1/ssh/certificate", token, body, &resp); err != nil {
		return false, fmt.Errorf("get ssh certificate: %w", err)
	}
	cert, err := parseCert([]byte(resp.Certificate))
	if err != nil {
		return false, fmt.Errorf("gateway sent no usable certificate: %w", err)
	}
	if string(cert.Key.Marshal()) != string(pub.Marshal()) {
		return false, errors.New("gateway certified another key")
	}
	if err := writeFileAtomic(opts.CertFile, ssh.MarshalAuthorizedKey(cert), 0o644); err != nil {
		return false, err
	}
	return true, nil
}

func parseCert(b []byte) (*ssh.Certificate, error) {
	k, _, _, _, err := ssh.ParseAuthorizedKey(b)
	if err != nil {
		return nil, err
	}
	c, ok := k.(*ssh.Certificate)
	if !ok || c.CertType != ssh.UserCert {
		return nil, errors.New("not a user certificate")
	}
	return c, nil
}

// certValid reports whether file holds a certificate for pub that is
// still valid at until.
func certValid(file string, pub ssh.PublicKey, until time.Time) bool {
	b, err := os.ReadFile(file)
	if err != nil {
		return false
	}
	c, err := parseCert(b)
	if err != nil || string(c.Key.Marshal()) != string(pub.Marshal()) {
		return false
	}
	return c.ValidBefore != ssh.CertTimeInfinity && until.Unix() < int64(c.ValidBefore) //nolint:gosec // Unix seconds fit
}
