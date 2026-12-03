package client

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/guettli/podide/internal/sshca"
)

// certGateway signs any key it gets, valid for ttl.
func certGateway(t *testing.T, ttl time.Duration) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	_, caPriv, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(caPriv)
	ca := sshca.New(signer)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/api/v1/ssh/certificate" || r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, `{"error":"no"}`, http.StatusUnauthorized)
			return
		}
		var req struct{ PublicKey string }
		_ = json.NewDecoder(r.Body).Decode(&req)
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(req.PublicKey))
		if err != nil {
			http.Error(w, `{"error":"bad key"}`, http.StatusBadRequest)
			return
		}
		cert, err := ca.SignUser(pub, "o", "n", ttl)
		if err != nil {
			http.Error(w, `{"error":"sign"}`, http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"certificate": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert)))})
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func TestRefreshCert(t *testing.T) {
	srv, calls := certGateway(t, 2*time.Hour)
	dir := t.TempDir()
	tf := filepath.Join(dir, "token")
	if err := WriteToken(tf, "tok"); err != nil {
		t.Fatal(err)
	}
	opts := CertOptions{
		Server: srv.URL, TokenFile: tf, MinValid: time.Hour,
		KeyFile: filepath.Join(dir, "id_ed25519"), CertFile: filepath.Join(dir, "certs", "gw-cert.pub"),
	}
	ctx := context.Background()
	fetched, err := RefreshCert(ctx, opts)
	if err != nil || !fetched {
		t.Fatalf("first: fetched=%v err=%v", fetched, err)
	}
	// Still valid for more than an hour: kept.
	if fetched, err = RefreshCert(ctx, opts); err != nil || fetched || calls.Load() != 1 {
		t.Fatalf("second: fetched=%v err=%v calls=%d", fetched, err, calls.Load())
	}
	// Ninety minutes later less than an hour is left: renewed.
	opts.Now = func() time.Time { return time.Now().Add(90 * time.Minute) }
	if fetched, err = RefreshCert(ctx, opts); err != nil || !fetched {
		t.Fatalf("renew: fetched=%v err=%v", fetched, err)
	}
	// A new key invalidates the old certificate.
	opts.Now = nil
	opts.KeyFile = filepath.Join(dir, "other_key")
	if fetched, err = RefreshCert(ctx, opts); err != nil || !fetched {
		t.Fatalf("new key: fetched=%v err=%v", fetched, err)
	}
}

func TestRefreshCertNeedsToken(t *testing.T) {
	srv, _ := certGateway(t, time.Hour)
	dir := t.TempDir()
	_, err := RefreshCert(context.Background(), CertOptions{
		Server: srv.URL, TokenFile: filepath.Join(dir, "missing"),
		KeyFile: filepath.Join(dir, "id"), CertFile: filepath.Join(dir, "c"),
	})
	if !errors.Is(err, ErrNoToken) {
		t.Fatalf("err = %v", err)
	}
}

// TestEnsureKeyConcurrent: parallel first connections agree on one key,
// and the .pub file matches it.
func TestEnsureKeyConcurrent(t *testing.T) {
	for range 5 {
		keyFile := filepath.Join(t.TempDir(), "id_ed25519")
		var wg sync.WaitGroup
		pubs := make([]ssh.PublicKey, 8)
		for i := range pubs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				p, err := EnsureKey(keyFile)
				if err != nil {
					t.Error(err)
				}
				pubs[i] = p
			}()
		}
		wg.Wait()
		for _, p := range pubs[1:] {
			if p == nil || string(p.Marshal()) != string(pubs[0].Marshal()) {
				t.Fatal("concurrent calls returned different keys")
			}
		}
		line, err := os.ReadFile(keyFile + ".pub")
		if err != nil || !samePublicKey(line, pubs[0]) {
			t.Fatalf(".pub does not match the private key: %v", err)
		}
	}
}

func TestEnsureKeyRepairsPub(t *testing.T) {
	keyFile := filepath.Join(t.TempDir(), "id_ed25519")
	pub, err := EnsureKey(keyFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile+".pub", []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGarbageGarbageGarbageGarbageGarbageGarbageGarb x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureKey(keyFile); err != nil {
		t.Fatal(err)
	}
	line, _ := os.ReadFile(keyFile + ".pub")
	if !samePublicKey(line, pub) {
		t.Fatal(".pub not repaired")
	}
}
