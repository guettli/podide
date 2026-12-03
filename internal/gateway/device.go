package gateway

import (
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"math/big"
	"strings"
	"sync"
	"time"
)

// Device login (like RFC 8628): the CLI gets a device code to poll with
// and a short user code the user types into the approval page.

const (
	userCodeAlphabet = "BCDFGHJKLMNPQRSTVWXZ" // no vowels: no words, no 0/O 1/I
	deviceTTL        = 10 * time.Minute
	maxPending       = 10000 // backstop; the per-address limit bites first
	maxPendingPerIP  = 10
	// decidedGrace keeps a decided login for the CLI's next poll even when
	// the decision came at the last moment; an approval still running
	// after it is considered dead.
	decidedGrace = time.Minute
)

var errTooManyLogins = errors.New("too many pending logins from this address; try again in a few minutes")

type deviceStatus int

const (
	devicePending deviceStatus = iota
	deviceApproving
	deviceApproved
	deviceDenied
)

type deviceLogin struct {
	deviceCode string
	userCode   string
	client     string // as the terminal reported it: unverified
	ip         string // where the start request came from
	limitKey   string // ip, grouped for the per-address limit
	created    time.Time
	expires    time.Time
	status     deviceStatus
	p          Principal
	token      string
}

type deviceLogins struct {
	mu       sync.Mutex
	now      func() time.Time
	byDevice map[string]*deviceLogin // key: sha256 of the device code
	byUser   map[string]*deviceLogin
	perIP    map[string]int
}

func newDeviceLogins(now func() time.Time) *deviceLogins {
	return &deviceLogins{now: now, byDevice: map[string]*deviceLogin{}, byUser: map[string]*deviceLogin{}, perIP: map[string]int{}}
}

func deviceKey(code string) string {
	sum := sha256.Sum256([]byte(code))
	return string(sum[:])
}

func (dl *deviceLogins) removeLocked(k string, d *deviceLogin) {
	delete(dl.byDevice, k)
	delete(dl.byUser, d.userCode)
	if dl.perIP[d.limitKey]--; dl.perIP[d.limitKey] <= 0 {
		delete(dl.perIP, d.limitKey)
	}
}

func (dl *deviceLogins) expireLocked() {
	now := dl.now()
	for k, d := range dl.byDevice {
		deadline := d.expires
		if d.status != devicePending {
			// An approval in progress may finish, and a decision waits for
			// the next poll, a little past the code's expiry.
			deadline = deadline.Add(decidedGrace)
		}
		if !now.Before(deadline) {
			dl.removeLocked(k, d)
		}
	}
}

func (dl *deviceLogins) start(client, ip, limitKey string) (*deviceLogin, error) {
	dl.mu.Lock()
	defer dl.mu.Unlock()
	dl.expireLocked()
	if len(dl.byDevice) >= maxPending || dl.perIP[limitKey] >= maxPendingPerIP {
		return nil, errTooManyLogins
	}
	var userCode string
	for {
		userCode = randomUserCode()
		if _, taken := dl.byUser[userCode]; !taken {
			break
		}
	}
	now := dl.now()
	d := &deviceLogin{deviceCode: randomString(32), userCode: userCode, client: client, ip: ip, limitKey: limitKey, created: now, expires: now.Add(deviceTTL)}
	dl.byDevice[deviceKey(d.deviceCode)] = d
	dl.byUser[userCode] = d
	dl.perIP[limitKey]++
	c := *d
	return &c, nil
}

// pending returns a copy of the pending login for code, or nil.
func (dl *deviceLogins) pending(code string) *deviceLogin {
	dl.mu.Lock()
	defer dl.mu.Unlock()
	dl.expireLocked()
	d, ok := dl.byUser[code]
	if !ok || d.status != devicePending {
		return nil
	}
	c := *d
	return &c
}

// reserve moves a pending login to "approving", so that only one request
// creates its token; it returns a copy, or nil when the code is not
// pending (expired, used, or being approved by another request).
func (dl *deviceLogins) reserve(code string) *deviceLogin {
	dl.mu.Lock()
	defer dl.mu.Unlock()
	dl.expireLocked()
	d, ok := dl.byUser[code]
	if !ok || d.status != devicePending {
		return nil
	}
	d.status = deviceApproving
	c := *d
	return &c
}

// release returns a reserved login to pending (token creation failed).
func (dl *deviceLogins) release(code string) {
	dl.mu.Lock()
	defer dl.mu.Unlock()
	if d, ok := dl.byUser[code]; ok && d.status == deviceApproving {
		d.status = devicePending
	}
}

// approve completes a reserved login with its token. It is false when
// the login is gone (the approval outlived the grace period); the caller
// then deletes the token nobody will fetch.
func (dl *deviceLogins) approve(code string, p Principal, token string) bool {
	dl.mu.Lock()
	defer dl.mu.Unlock()
	d, ok := dl.byUser[code]
	if !ok || d.status != deviceApproving {
		return false
	}
	d.status, d.p, d.token = deviceApproved, p, token
	return true
}

// deny refuses a pending login; false when it is not pending.
func (dl *deviceLogins) deny(code string) bool {
	dl.mu.Lock()
	defer dl.mu.Unlock()
	dl.expireLocked()
	d, ok := dl.byUser[code]
	if !ok || d.status != devicePending {
		return false
	}
	d.status = deviceDenied
	return true
}

// poll reports a login's state; a decided login is answered once and
// then forgotten, so the token is handed out a single time.
func (dl *deviceLogins) poll(deviceCode string) pollResponse {
	dl.mu.Lock()
	defer dl.mu.Unlock()
	dl.expireLocked()
	k := deviceKey(deviceCode)
	d, ok := dl.byDevice[k]
	if !ok {
		return pollResponse{Status: "expired"}
	}
	switch d.status {
	case devicePending, deviceApproving:
		return pollResponse{Status: "pending"}
	case deviceDenied:
		dl.removeLocked(k, d)
		return pollResponse{Status: "denied"}
	}
	dl.removeLocked(k, d)
	return pollResponse{Status: "approved", Token: d.token, Owner: d.p.Owner, Name: d.p.Name}
}

func randomUserCode() string {
	var b strings.Builder
	n := big.NewInt(int64(len(userCodeAlphabet)))
	for range 8 {
		i, err := rand.Int(rand.Reader, n)
		if err != nil {
			panic(err)
		}
		b.WriteByte(userCodeAlphabet[i.Int64()])
	}
	return b.String()
}

// normalizeUserCode accepts "bcdf-ghjk", "BCDF GHJK", ….
func normalizeUserCode(s string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(s) {
		if r >= 'A' && r <= 'Z' {
			b.WriteRune(r)
		}
	}
	if b.Len() > 8 {
		return ""
	}
	return b.String()
}

func formatUserCode(c string) string {
	if len(c) != 8 {
		return c
	}
	return c[:4] + "-" + c[4:]
}

// approvals limits how many tokens one owner can create per hour, so a
// session cannot flood the cluster with token Secrets.
type approvals struct {
	mu    sync.Mutex
	now   func() time.Time
	limit int
	seen  map[string][]time.Time
}

func (a *approvals) allow(owner string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	cutoff := a.now().Add(-time.Hour)
	recent := a.seen[owner][:0]
	for _, t := range a.seen[owner] {
		if t.After(cutoff) {
			recent = append(recent, t)
		}
	}
	if len(recent) >= a.limit {
		a.seen[owner] = recent
		return false
	}
	a.seen[owner] = append(recent, a.now())
	return true
}
