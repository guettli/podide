package gateway

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
)

// Principal is an authenticated caller.
type Principal struct {
	// Owner is the identity workspaces are owned by ("<issuer>#<subject>").
	Owner string
	// Name is for display: the e-mail or user name the IdP reported.
	Name string
}

// ErrUnauthenticated means the request carried no valid credentials.
var ErrUnauthenticated = errors.New("unauthenticated")

// Authenticator finds the caller of a request.
type Authenticator interface {
	Authenticate(r *http.Request) (Principal, error)
}

// bearerToken returns the request's "Authorization: Bearer" token.
func bearerToken(r *http.Request) (string, bool) {
	scheme, token, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || strings.TrimSpace(token) == "" {
		return "", false
	}
	return strings.TrimSpace(token), true
}

// HashToken is how token files store a token: hex SHA-256. Tokens are long
// random strings, so a plain hash is enough.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// StaticTokens authenticates bearer tokens listed in a file, one
// "<sha256-hex> <owner>" per line ('#' starts a comment). It is for
// development and first tests, until OIDC login issues tokens.
type StaticTokens struct {
	owners map[string]string // hash → owner
}

// LoadStaticTokens reads a token file.
func LoadStaticTokens(path string) (*StaticTokens, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	t := &StaticTokens{owners: map[string]string{}}
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 2 {
			return nil, fmt.Errorf("%s:%d: want \"<sha256-hex> <owner>\"", path, n)
		}
		hash, owner := strings.ToLower(f[0]), f[1]
		if b, err := hex.DecodeString(hash); err != nil || len(b) != sha256.Size {
			return nil, fmt.Errorf("%s:%d: %q is not a hex SHA-256", path, n, f[0])
		}
		if _, dup := t.owners[hash]; dup {
			return nil, fmt.Errorf("%s:%d: duplicate token hash", path, n)
		}
		t.owners[hash] = owner
	}
	return t, sc.Err()
}

// Authenticate implements Authenticator.
func (t *StaticTokens) Authenticate(r *http.Request) (Principal, error) {
	token, ok := bearerToken(r)
	if !ok {
		return Principal{}, ErrUnauthenticated
	}
	owner, ok := t.owners[HashToken(token)]
	if !ok {
		return Principal{}, ErrUnauthenticated
	}
	return Principal{Owner: owner}, nil
}
