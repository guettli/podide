package gateway

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/guettli/podide/internal/workspace"
)

// tokenPrefix marks podide API tokens, so secret scanners can find them.
const tokenPrefix = "pdt_"

// newToken returns a random API token.
func newToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return tokenPrefix + base64.RawURLEncoding.EncodeToString(b), nil
}

// TokenStore issues and checks API tokens. Only hashes are stored.
type TokenStore interface {
	Create(ctx context.Context, p Principal, client string, ttl time.Duration) (string, error)
	Lookup(ctx context.Context, token string) (Principal, error)
	Delete(ctx context.Context, token string) error
}

// TokenAuth authenticates bearer tokens from a TokenStore.
type TokenAuth struct{ Store TokenStore }

// Authenticate implements Authenticator.
func (a TokenAuth) Authenticate(r *http.Request) (Principal, error) {
	token, ok := bearerToken(r)
	if !ok || !strings.HasPrefix(token, tokenPrefix) {
		return Principal{}, ErrUnauthenticated
	}
	return a.Store.Lookup(r.Context(), token)
}

// Authenticators tries each Authenticator in turn.
type Authenticators []Authenticator

// Authenticate implements Authenticator.
func (as Authenticators) Authenticate(r *http.Request) (Principal, error) {
	for _, a := range as {
		p, err := a.Authenticate(r)
		if err == nil {
			return p, nil
		}
		if !errors.Is(err, ErrUnauthenticated) {
			return Principal{}, err
		}
	}
	return Principal{}, ErrUnauthenticated
}

// SecretTokenStore keeps one Secret per token, named after the token's
// hash, so a lookup is a single GET and needs no list permission.
type SecretTokenStore struct {
	Client    client.Client
	Namespace string
	Now       func() time.Time // nil means time.Now
}

const (
	labelToken        = workspace.Domain + "/token"
	tokenSecretPrefix = "podide-token-"
)

func tokenSecretName(hash string) string { return tokenSecretPrefix + hash[:40] }

func (s *SecretTokenStore) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Create implements TokenStore.
func (s *SecretTokenStore) Create(ctx context.Context, p Principal, clientName string, ttl time.Duration) (string, error) {
	token, err := newToken()
	if err != nil {
		return "", err
	}
	hash := HashToken(token)
	expires := s.now().Add(ttl).UTC()
	sec := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{
			Name:      tokenSecretName(hash),
			Namespace: s.Namespace,
			Labels:    map[string]string{labelToken: "true"},
		},
		Type: "podide.sharedinbox.de/token",
		Data: map[string][]byte{
			"hash":    []byte(hash),
			"owner":   []byte(p.Owner),
			"name":    []byte(p.Name),
			"client":  []byte(clientName),
			"expires": []byte(expires.Format(time.RFC3339)),
		},
	}
	if err := s.Client.Create(ctx, sec); err != nil {
		return "", fmt.Errorf("store token: %w", err)
	}
	return token, nil
}

// Delete implements TokenStore.
func (s *SecretTokenStore) Delete(ctx context.Context, token string) error {
	sec := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: s.Namespace, Name: tokenSecretName(HashToken(token))}}
	if err := s.Client.Delete(ctx, sec); err != nil && !apierrors.IsNotFound(err) {
		return fmt.Errorf("delete token: %w", err)
	}
	return nil
}

// CollectExpired deletes the Secrets of expired tokens. It needs list and
// delete on Secrets in the token namespace.
func (s *SecretTokenStore) CollectExpired(ctx context.Context) (int, error) {
	var list corev1.SecretList
	if err := s.Client.List(ctx, &list, client.InNamespace(s.Namespace), client.MatchingLabels{labelToken: "true"}); err != nil {
		return 0, fmt.Errorf("list token secrets: %w", err)
	}
	n := 0
	for i := range list.Items {
		sec := &list.Items[i]
		expires, err := time.Parse(time.RFC3339, string(sec.Data["expires"]))
		if err == nil && s.now().Before(expires) {
			continue
		}
		if err := s.Client.Delete(ctx, sec); err != nil && !apierrors.IsNotFound(err) {
			return n, fmt.Errorf("delete token secret %s: %w", sec.Name, err)
		}
		n++
	}
	return n, nil
}

// Lookup implements TokenStore.
func (s *SecretTokenStore) Lookup(ctx context.Context, token string) (Principal, error) {
	hash := HashToken(token)
	var sec corev1.Secret
	err := s.Client.Get(ctx, types.NamespacedName{Namespace: s.Namespace, Name: tokenSecretName(hash)}, &sec)
	if apierrors.IsNotFound(err) {
		return Principal{}, ErrUnauthenticated
	}
	if err != nil {
		return Principal{}, fmt.Errorf("look up token: %w", err)
	}
	if string(sec.Data["hash"]) != hash || sec.Labels[labelToken] != "true" {
		return Principal{}, ErrUnauthenticated
	}
	expires, err := time.Parse(time.RFC3339, string(sec.Data["expires"]))
	if err != nil || !s.now().Before(expires) {
		return Principal{}, ErrUnauthenticated
	}
	owner := string(sec.Data["owner"])
	if owner == "" {
		return Principal{}, ErrUnauthenticated
	}
	return Principal{Owner: owner, Name: string(sec.Data["name"])}, nil
}

// MemoryTokenStore is a TokenStore for tests and single-process trials.
type MemoryTokenStore struct {
	mu     sync.Mutex
	tokens map[string]memToken
}

type memToken struct {
	p       Principal
	expires time.Time
}

// Create implements TokenStore.
func (m *MemoryTokenStore) Create(_ context.Context, p Principal, _ string, ttl time.Duration) (string, error) {
	token, err := newToken()
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tokens == nil {
		m.tokens = map[string]memToken{}
	}
	m.tokens[HashToken(token)] = memToken{p, time.Now().Add(ttl)}
	return token, nil
}

// Delete implements TokenStore.
func (m *MemoryTokenStore) Delete(_ context.Context, token string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.tokens, HashToken(token))
	return nil
}

// Lookup implements TokenStore.
func (m *MemoryTokenStore) Lookup(_ context.Context, token string) (Principal, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tokens[HashToken(token)]
	if !ok || !time.Now().Before(t.expires) {
		return Principal{}, ErrUnauthenticated
	}
	return t.p, nil
}
