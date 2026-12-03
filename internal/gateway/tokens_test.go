package gateway

import (
	"context"
	"errors"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/guettli/podide/internal/workspace"
)

func TestSecretTokenStore(t *testing.T) {
	scheme, err := workspace.Scheme()
	if err != nil {
		t.Fatal(err)
	}
	kc := fake.NewClientBuilder().WithScheme(scheme).Build()
	now := time.Unix(1_000_000, 0)
	s := &SecretTokenStore{Client: kc, Namespace: "podide", Now: func() time.Time { return now }}
	ctx := context.Background()
	alice := Principal{Owner: "https://idp#alice", Name: "alice@example.com"}
	token, err := s.Create(ctx, alice, "laptop", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := s.Lookup(ctx, token); err != nil || p != alice {
		t.Fatalf("lookup: %+v %v", p, err)
	}
	if _, err := s.Lookup(ctx, token+"x"); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("wrong token: %v", err)
	}
	// The Secret holds the hash, never the token.
	var sec corev1.Secret
	if err := kc.Get(ctx, types.NamespacedName{Namespace: "podide", Name: tokenSecretName(HashToken(token))}, &sec); err != nil {
		t.Fatal(err)
	}
	if len(sec.Data) == 0 {
		t.Fatal("secret has no data")
	}
	for k, v := range sec.Data {
		if string(v) == token {
			t.Errorf("token stored in %s", k)
		}
	}
	now = now.Add(2 * time.Hour)
	if _, err := s.Lookup(ctx, token); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("expired token: %v", err)
	}
}

func TestTokenAuthRejectsForeignTokens(t *testing.T) {
	a := TokenAuth{Store: &MemoryTokenStore{}}
	r := newRequestWithToken("not-a-podide-token")
	if _, err := a.Authenticate(r); !errors.Is(err, ErrUnauthenticated) {
		t.Fatal(err)
	}
}

func TestCollectExpired(t *testing.T) {
	scheme, _ := workspace.Scheme()
	kc := fake.NewClientBuilder().WithScheme(scheme).Build()
	now := time.Unix(1_000_000, 0)
	s := &SecretTokenStore{Client: kc, Namespace: "podide", Now: func() time.Time { return now }}
	ctx := context.Background()
	short, _ := s.Create(ctx, Principal{Owner: "o"}, "c", time.Hour)
	long, _ := s.Create(ctx, Principal{Owner: "o"}, "c", 48*time.Hour)
	now = now.Add(2 * time.Hour)
	n, err := s.CollectExpired(ctx)
	if err != nil || n != 1 {
		t.Fatalf("collected %d, %v", n, err)
	}
	var list corev1.SecretList
	_ = kc.List(ctx, &list)
	if len(list.Items) != 1 || list.Items[0].Name != tokenSecretName(HashToken(long)) {
		t.Fatalf("left: %d secrets", len(list.Items))
	}
	_ = short
}
