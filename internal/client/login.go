package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// LoginOptions configure Login.
type LoginOptions struct {
	Server    string
	TokenFile string // "" means TokenFile(Server)
	Client    string // shown on the approval page; "" means the host name
	HTTP      *http.Client
	Sleep     func(context.Context, time.Duration) // nil: wait, or stop when ctx ends
	// OnCode shows the verification URL and code; nil prints them to out.
	// The URL is checked to be on the gateway first.
	OnCode func(verificationURL, userCode string)
}

// LoginResult is what Login stored.
type LoginResult struct {
	TokenFile string
	Name      string // the identity the token belongs to, for display
}

type loginStart struct {
	DeviceCode      string `json:"deviceCode"`
	UserCode        string `json:"userCode"`
	VerificationURL string `json:"verificationUrl"`
	ExpiresIn       int    `json:"expiresIn"`
	Interval        int    `json:"interval"`
}

// tokenRE is what a podide API token looks like; anything else from the
// server is not written to disk.
var tokenRE = regexp.MustCompile(`^pdt_[A-Za-z0-9_-]{20,200}$`)

// userCodeRE: what the user compares on the approval page.
var userCodeRE = regexp.MustCompile(`^[A-Z0-9-]{4,16}$`)

// sameOrigin checks that raw is on server's origin (scheme, host and port,
// ignoring case and default ports) and returns it re-serialised.
func sameOrigin(server *url.URL, raw string) (string, error) {
	v, err := url.Parse(raw)
	if err != nil || v.User != nil || v.Opaque != "" || !strings.EqualFold(v.Scheme, server.Scheme) ||
		!strings.EqualFold(v.Hostname(), server.Hostname()) || port(v) != port(server) {
		return "", fmt.Errorf("the gateway sent a login URL outside %s", server.String())
	}
	return v.String(), nil
}

// port is u's port, or the scheme's default.
func port(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if strings.EqualFold(u.Scheme, "https") {
		return "443"
	}
	return "80"
}

type loginPoll struct {
	Status string `json:"status"`
	Token  string `json:"token"`
	Name   string `json:"name"`
}

// Login runs the device login: it shows a code, waits until the user
// approves it in the browser, and writes the token the gateway issues.
// Nothing needs a local browser, so it works over ssh, too.
func Login(ctx context.Context, out io.Writer, opts LoginOptions) (*LoginResult, error) {
	u, err := ParseServer(opts.Server)
	if err != nil {
		return nil, err
	}
	tokenFile := opts.TokenFile
	if tokenFile == "" {
		if tokenFile, err = TokenFile(u); err != nil {
			return nil, err
		}
	}
	hc := opts.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second, CheckRedirect: noRedirects.CheckRedirect}
	}
	sleep := opts.Sleep
	if sleep == nil {
		sleep = func(ctx context.Context, d time.Duration) {
			select {
			case <-ctx.Done():
			case <-time.After(d):
			}
		}
	}
	clientName := opts.Client
	if clientName == "" {
		clientName, _ = os.Hostname()
	}

	var start loginStart
	if err := postJSON(ctx, hc, u.String()+"/api/v1/cli-login/start", map[string]string{"client": clientName}, &start); err != nil {
		return nil, fmt.Errorf("start login: %w", err)
	}
	if !userCodeRE.MatchString(start.UserCode) {
		return nil, errors.New("the gateway sent an invalid login code")
	}
	if opts.OnCode != nil {
		// A tool opens this URL in the browser: it must be the gateway.
		v, err := sameOrigin(u, start.VerificationURL)
		if err != nil {
			return nil, err
		}
		opts.OnCode(v, start.UserCode)
	} else {
		// A person reads it; it may legitimately differ from --server
		// (e.g. a port-forward to the gateway).
		_, _ = fmt.Fprintf(out, "Open %s\nand enter the code: %s\n\nWaiting for approval...\n",
			printable(start.VerificationURL), start.UserCode)
	}

	interval := time.Duration(start.Interval) * time.Second
	if interval < time.Second || interval > 30*time.Second {
		interval = 2 * time.Second
	}
	if start.ExpiresIn <= 0 || start.ExpiresIn > 3600 {
		start.ExpiresIn = 600
	}
	deadline := time.Now().Add(time.Duration(start.ExpiresIn)*time.Second + interval)
	var poll loginPoll
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := postJSON(ctx, hc, u.String()+"/api/v1/cli-login/poll", map[string]string{"deviceCode": start.DeviceCode}, &poll); err != nil {
			return nil, fmt.Errorf("poll login: %w", err)
		}
		if poll.Status != "pending" {
			break
		}
		if time.Now().After(deadline) {
			return nil, errors.New("login expired; run podide login again")
		}
		sleep(ctx, interval)
	}
	switch poll.Status {
	case "approved":
	case "denied":
		return nil, errors.New("login denied in the browser")
	default:
		return nil, errors.New("login expired; run podide login again")
	}
	if !tokenRE.MatchString(poll.Token) {
		return nil, errors.New("the gateway approved the login but sent no valid token")
	}
	if err := WriteToken(tokenFile, poll.Token); err != nil {
		return nil, err
	}
	return &LoginResult{TokenFile: tokenFile, Name: printable(poll.Name)}, nil
}

func postJSON(ctx context.Context, hc *http.Client, u string, body, out any) error {
	return postJSONAuth(ctx, hc, u, "", body, out)
}

func postJSONAuth(ctx context.Context, hc *http.Client, u, token string, body, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &e) == nil && e.Error != "" {
			return fmt.Errorf("%s (%d)", printable(e.Error), resp.StatusCode)
		}
		return fmt.Errorf("%s: %s", u, printable(resp.Status))
	}
	return json.Unmarshal(data, out)
}
