package gateway

import (
	"context"
	"errors"
	"fmt"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// IdentityProvider is the browser login: an OIDC authorization code flow
// with PKCE in production, a fake in tests.
type IdentityProvider interface {
	// AuthCodeURL is where to send the browser.
	AuthCodeURL(state, nonce, verifier string) string
	// Exchange redeems the code from the callback and returns who logged
	// in.
	Exchange(ctx context.Context, code, verifier, nonce string) (Principal, error)
}

// OIDCProvider implements IdentityProvider for any OpenID Connect issuer.
type OIDCProvider struct {
	issuer   string
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
}

// NewOIDCProvider discovers the issuer. redirectURL is the gateway's
// <external URL>/auth/callback, registered with the IdP.
func NewOIDCProvider(ctx context.Context, issuer, clientID, clientSecret, redirectURL string) (*OIDCProvider, error) {
	p, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, fmt.Errorf("oidc discovery for %s: %w", issuer, err)
	}
	return &OIDCProvider{
		issuer: issuer,
		oauth: oauth2.Config{
			ClientID:     clientID,
			ClientSecret: clientSecret,
			Endpoint:     p.Endpoint(),
			RedirectURL:  redirectURL,
			Scopes:       []string{oidc.ScopeOpenID, "email", "profile"},
		},
		verifier: p.Verifier(&oidc.Config{ClientID: clientID}),
	}, nil
}

// AuthCodeURL implements IdentityProvider.
func (o *OIDCProvider) AuthCodeURL(state, nonce, verifier string) string {
	return o.oauth.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier))
}

// Exchange implements IdentityProvider. The owner is "<iss>#<sub>": the
// only pair OIDC guarantees to be stable and unique.
func (o *OIDCProvider) Exchange(ctx context.Context, code, verifier, nonce string) (Principal, error) {
	tok, err := o.oauth.Exchange(ctx, code, oauth2.VerifierOption(verifier))
	if err != nil {
		return Principal{}, fmt.Errorf("oidc code exchange: %w", err)
	}
	raw, ok := tok.Extra("id_token").(string)
	if !ok || raw == "" {
		return Principal{}, errors.New("oidc: no id_token in the token response")
	}
	idt, err := o.verifier.Verify(ctx, raw)
	if err != nil {
		return Principal{}, fmt.Errorf("oidc: verify id_token: %w", err)
	}
	if idt.Nonce != nonce {
		return Principal{}, errors.New("oidc: id_token nonce mismatch")
	}
	var claims struct {
		Email             string `json:"email"`
		PreferredUsername string `json:"preferred_username"`
		Name              string `json:"name"`
	}
	_ = idt.Claims(&claims)
	name := claims.Email
	if name == "" {
		name = claims.PreferredUsername
	}
	if name == "" {
		name = claims.Name
	}
	if name == "" {
		name = idt.Subject
	}
	return Principal{Owner: idt.Issuer + "#" + idt.Subject, Name: name}, nil
}
