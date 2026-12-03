package gateway

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// fakeIssuer serves discovery, JWKS and a token endpoint that returns an
// id_token with the given nonce.
func fakeIssuer(t *testing.T, nonce *string) *httptest.Server {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "k1"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": srv.URL, "authorization_endpoint": srv.URL + "/authorize", "token_endpoint": srv.URL + "/token",
			"jwks_uri": srv.URL + "/jwks", "id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("code_verifier") == "" {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		claims, _ := json.Marshal(map[string]any{
			"iss": srv.URL, "sub": "alice-sub", "aud": "podide", "exp": time.Now().Add(time.Hour).Unix(),
			"iat": time.Now().Unix(), "nonce": *nonce, "email": "alice@example.com",
		})
		jws, err := signer.Sign(claims)
		if err != nil {
			t.Error(err)
			return
		}
		idt, _ := jws.CompactSerialize()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": idt})
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func TestOIDCProvider(t *testing.T) {
	nonce := "n1"
	iss := fakeIssuer(t, &nonce)
	ctx := context.Background()
	p, err := NewOIDCProvider(ctx, iss.URL, "podide", "secret", "https://gw/auth/callback")
	if err != nil {
		t.Fatal(err)
	}
	u := p.AuthCodeURL("st", "n1", "verifier-verifier-verifier-verifier-verifier")
	for _, want := range []string{"state=st", "nonce=n1", "code_challenge_method=S256", "redirect_uri=https%3A%2F%2Fgw%2Fauth%2Fcallback"} {
		if !strings.Contains(u, want) {
			t.Errorf("auth URL %s lacks %s", u, want)
		}
	}
	who, err := p.Exchange(ctx, "code", "verifier-verifier-verifier-verifier-verifier", "n1")
	if err != nil {
		t.Fatal(err)
	}
	if who.Owner != iss.URL+"#alice-sub" || who.Name != "alice@example.com" {
		t.Errorf("principal = %+v", who)
	}
	nonce = "replayed"
	if _, err := p.Exchange(ctx, "code", "verifier-verifier-verifier-verifier-verifier", "n1"); err == nil || !strings.Contains(err.Error(), "nonce") {
		t.Errorf("nonce mismatch: err = %v", err)
	}
}
