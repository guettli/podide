package gateway

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"
)

// cookies signs small JSON values into cookies with HMAC-SHA256. They are
// readable by the user, not forgeable; nothing secret goes into them.
type cookies struct {
	key    []byte
	secure bool
	now    func() time.Time
}

// NewSessionKey returns a random signing key.
func NewSessionKey() ([]byte, error) {
	k := make([]byte, 32)
	_, err := rand.Read(k)
	return k, err
}

var errBadCookie = errors.New("missing, invalid or expired cookie")

type envelope struct {
	Exp int64           `json:"exp"`
	V   json.RawMessage `json:"v"`
}

func (c *cookies) mac(name, payload string) string {
	m := hmac.New(sha256.New, c.key)
	m.Write([]byte(name + "\x00" + payload))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// set stores v in cookie name for ttl. The name is part of the MAC, so a
// value cannot be moved to another cookie.
func (c *cookies) set(w http.ResponseWriter, name string, v any, ttl time.Duration) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	env, err := json.Marshal(envelope{Exp: c.now().Add(ttl).Unix(), V: raw})
	if err != nil {
		return err
	}
	payload := base64.RawURLEncoding.EncodeToString(env)
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    payload + "." + c.mac(name, payload),
		Path:     "/",
		MaxAge:   int(ttl.Seconds()),
		HttpOnly: true,
		Secure:   c.secure,
		SameSite: http.SameSiteLaxMode,
	})
	return nil
}

// get reads cookie name into v.
func (c *cookies) get(r *http.Request, name string, v any) error {
	ck, err := r.Cookie(name)
	if err != nil {
		return errBadCookie
	}
	payload, mac, ok := strings.Cut(ck.Value, ".")
	if !ok || !hmac.Equal([]byte(mac), []byte(c.mac(name, payload))) {
		return errBadCookie
	}
	b, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return errBadCookie
	}
	var env envelope
	if json.Unmarshal(b, &env) != nil || c.now().Unix() >= env.Exp {
		return errBadCookie
	}
	if json.Unmarshal(env.V, v) != nil {
		return errBadCookie
	}
	return nil
}

func (c *cookies) clear(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: c.secure, SameSite: http.SameSiteLaxMode})
}

// randomString returns n random bytes, base64url-encoded.
func randomString(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand does not fail on supported platforms
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
