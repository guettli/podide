package gateway

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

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

// ErrNotAllowed means the IdP vouched for the user, but the gateway's
// policy does not admit them.
var ErrNotAllowed = errors.New("identity not allowed")

// Policy decides who may use the gateway after the IdP authenticated
// them. A public issuer (Google, GitHub via Dex) vouches for anybody, so
// there is no default: set AllowAny explicitly to admit everyone the IdP
// accepts.
type Policy struct {
	AllowAny bool
	// Emails and EmailDomains admit users by a verified e-mail address
	// (email_verified must be true).
	Emails       []string
	EmailDomains []string
}

// Empty reports whether the policy admits nobody.
func (p Policy) Empty() bool {
	return !p.AllowAny && len(p.Emails) == 0 && len(p.EmailDomains) == 0
}

func (p Policy) allows(email string, verified bool) bool {
	if p.AllowAny {
		return true
	}
	if !verified || email == "" {
		return false
	}
	email = strings.ToLower(email)
	if slices.Contains(p.Emails, email) {
		return true
	}
	_, domain, ok := strings.Cut(email, "@")
	return ok && slices.Contains(p.EmailDomains, domain)
}

// OIDCProvider implements IdentityProvider for any OpenID Connect issuer.
type OIDCProvider struct {
	issuer   string
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
	policy   Policy
}

// NewOIDCProvider discovers the issuer. redirectURL is the gateway's
// <external URL>/auth/callback, registered with the IdP.
func NewOIDCProvider(ctx context.Context, issuer, clientID, clientSecret, redirectURL string, policy Policy) (*OIDCProvider, error) {
	if policy.Empty() {
		return nil, errors.New("no login policy: allow e-mail addresses or domains, or allow any identity explicitly")
	}
	for i, e := range policy.Emails {
		policy.Emails[i] = strings.ToLower(e)
	}
	for i, d := range policy.EmailDomains {
		policy.EmailDomains[i] = strings.ToLower(strings.TrimPrefix(d, "@"))
	}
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
		policy:   policy,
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
		EmailVerified     any    `json:"email_verified"` // bool, or "true" from some IdPs
		PreferredUsername string `json:"preferred_username"`
		Name              string `json:"name"`
	}
	if err := idt.Claims(&claims); err != nil {
		return Principal{}, fmt.Errorf("oidc: claims: %w", err)
	}
	verified := claims.EmailVerified == true || claims.EmailVerified == "true"
	if !o.policy.allows(claims.Email, verified) {
		return Principal{}, fmt.Errorf("%w: %s#%s (email %q, verified %v)", ErrNotAllowed, idt.Issuer, idt.Subject, claims.Email, verified)
	}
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
