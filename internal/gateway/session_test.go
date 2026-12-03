package gateway

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestCookies(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	c := &cookies{key: []byte("0123456789abcdef0123456789abcdef"), now: func() time.Time { return now }}
	rec := httptest.NewRecorder()
	if err := c.set(rec, "a", session{Owner: "alice"}, time.Minute); err != nil {
		t.Fatal(err)
	}
	ck := rec.Result().Cookies()[0]
	if !ck.HttpOnly || ck.SameSite != http.SameSiteLaxMode {
		t.Errorf("cookie flags: %+v", ck)
	}
	req := func(name, value string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.AddCookie(&http.Cookie{Name: name, Value: value})
		return r
	}
	var s session
	if err := c.get(req("a", ck.Value), "a", &s); err != nil || s.Owner != "alice" {
		t.Fatalf("roundtrip: %+v %v", s, err)
	}
	if err := c.get(req("b", ck.Value), "b", &s); err == nil {
		t.Error("value accepted under another cookie name")
	}
	if err := c.get(req("a", "x"+ck.Value), "a", &s); err == nil {
		t.Error("tampered value accepted")
	}
	other := &cookies{key: []byte("another key, also thirty-two by!"), now: c.now}
	if err := other.get(req("a", ck.Value), "a", &s); err == nil {
		t.Error("value accepted with another key")
	}
	now = now.Add(2 * time.Minute)
	if err := c.get(req("a", ck.Value), "a", &s); err == nil {
		t.Error("expired value accepted")
	}
}
