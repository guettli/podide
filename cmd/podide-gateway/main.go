// Command podide-gateway runs in the cluster: it authenticates developers
// and relays their ssh connections to workspace pods. Run it behind an
// ingress that terminates TLS.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/go-logr/logr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	kubeconfig "sigs.k8s.io/controller-runtime/pkg/client/config"
	ctrllog "sigs.k8s.io/controller-runtime/pkg/log"

	"github.com/guettli/podide/internal/gateway"
	"github.com/guettli/podide/internal/sshca"
	"github.com/guettli/podide/internal/version"
	"github.com/guettli/podide/internal/workspace"
)

func main() {
	if err := run(); err != nil {
		slog.Error("podide-gateway", "err", err)
		os.Exit(1)
	}
}

type options struct {
	listen, workspaceNamespace, tokenNamespace, tokensFile string
	externalURL, issuer, clientID, clientSecretFile        string
	sessionKeyFile, allowedEmails, allowedDomains          string
	caKeyFile                                              string
	maxWorkspaces                                          int
	certTTL                                                time.Duration
	allowAny                                               bool
	tokenTTL                                               time.Duration
	sshPort, forwardedForHops                              int
}

func run() error {
	var o options
	flag.StringVar(&o.listen, "listen", ":8080", "HTTP listen address")
	flag.StringVar(&o.workspaceNamespace, "workspace-namespace", "", "namespace of the workspaces' SandboxClaims")
	flag.StringVar(&o.tokenNamespace, "token-namespace", os.Getenv("POD_NAMESPACE"), "namespace of the Secrets holding API tokens; keep it apart from the workspaces; default: $POD_NAMESPACE")
	flag.StringVar(&o.tokensFile, "tokens-file", "", `optional file of "<sha256-hex> <owner>" lines (static tokens, e.g. for CI)`)
	flag.StringVar(&o.externalURL, "external-url", "", "public URL of the gateway, e.g. https://podide.example.com")
	flag.StringVar(&o.issuer, "oidc-issuer", "", "OIDC issuer URL")
	flag.StringVar(&o.clientID, "oidc-client-id", "", "OIDC client ID")
	flag.StringVar(&o.clientSecretFile, "oidc-client-secret-file", "", "file holding the OIDC client secret")
	flag.StringVar(&o.sessionKeyFile, "session-key-file", "", "file with at least 32 bytes that sign session cookies; default: a random key (sessions end on restart)")
	flag.StringVar(&o.allowedEmails, "allowed-emails", "", "comma-separated verified e-mail addresses that may log in")
	flag.StringVar(&o.allowedDomains, "allowed-email-domains", "", "comma-separated domains of verified e-mail addresses that may log in")
	flag.BoolVar(&o.allowAny, "allow-any-identity", false, "admit everybody the OIDC issuer authenticates (only for a private issuer)")
	flag.IntVar(&o.forwardedForHops, "forwarded-for-hops", 1, "proxies in front of the gateway that append to X-Forwarded-For (ingress: 1, cloud load balancer + ingress: 2; 0: use the TCP peer)")
	flag.DurationVar(&o.tokenTTL, "token-ttl", 30*24*time.Hour, "lifetime of tokens issued by podide login")
	flag.IntVar(&o.sshPort, "ssh-port", gateway.DefaultSSHPort, "sshd port in workspace pods")
	flag.StringVar(&o.caKeyFile, "ssh-ca-key-file", "", `SSH CA private key (ssh-keygen -t ed25519 -N "" -f ca); workspaces trust its certificates`)
	flag.IntVar(&o.maxWorkspaces, "max-workspaces-per-user", gateway.DefaultMaxWorkspaces, "workspaces one user may have")
	flag.DurationVar(&o.certTTL, "ssh-cert-ttl", gateway.DefaultCertTTL, "validity of user certificates")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version.Version)
		return nil
	}
	if o.maxWorkspaces < 1 {
		return errors.New("--max-workspaces-per-user must be at least 1")
	}
	if o.certTTL < 2*time.Hour {
		return errors.New("--ssh-cert-ttl must be at least 2h: clients renew when less than an hour is left")
	}
	if o.caKeyFile == "" {
		return errors.New("pass --ssh-ca-key-file: workspaces accept only certificates signed by it")
	}
	ca, err := sshca.Load(o.caKeyFile)
	if err != nil {
		return err
	}
	if o.workspaceNamespace == "" || o.tokenNamespace == "" {
		return errors.New("pass --workspace-namespace and --token-namespace (or set $POD_NAMESPACE)")
	}
	if o.workspaceNamespace == o.tokenNamespace {
		slog.Warn("tokens and workspaces share a namespace: the gateway can then read every Secret the workspaces use; prefer a namespace of its own", "namespace", o.tokenNamespace)
	}
	ctrllog.SetLogger(logr.FromSlogHandler(slog.Default().Handler()))
	restCfg, err := kubeconfig.GetConfig()
	if err != nil {
		return err
	}
	scheme, err := workspace.Scheme()
	if err != nil {
		return err
	}
	kc, err := client.New(restCfg, client.Options{Scheme: scheme})
	if err != nil {
		return err
	}
	tokens := &gateway.SecretTokenStore{Client: kc, Namespace: o.tokenNamespace}
	auth := gateway.Authenticators{gateway.TokenAuth{Store: tokens}}
	if o.tokensFile != "" {
		st, err := gateway.LoadStaticTokens(o.tokensFile)
		if err != nil {
			return err
		}
		auth = append(auth, st)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	login, err := loginConfig(ctx, o, tokens)
	if err != nil {
		return err
	}
	if login == nil && o.tokensFile == "" {
		return errors.New("no way to authenticate: pass --oidc-issuer (with --external-url, --oidc-client-id) or --tokens-file")
	}
	store := &workspace.Store{Client: kc, Namespace: o.workspaceNamespace}
	g := gateway.New(gateway.Config{
		Auth:          auth,
		Workspaces:    store,
		Manager:       store,
		MaxWorkspaces: o.maxWorkspaces,
		SSHPort:       o.sshPort,
		Login:         login,
		CA:            ca,
		CertTTL:       o.certTTL,
	})
	go collectExpiredTokens(ctx, tokens)

	// No ReadTimeout/WriteTimeout: tunnels are long-lived hijacked
	// connections; the WebSocket ping bounds dead ones.
	srv := &http.Server{Addr: o.listen, Handler: g, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	slog.Info("podide-gateway listening", "addr", o.listen, "workspaces", o.workspaceNamespace, "tokens", o.tokenNamespace, "version", version.Version)
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	err = srv.Shutdown(sctx)
	g.Shutdown()
	return err
}

// collectExpiredTokens deletes expired token Secrets every hour.
func collectExpiredTokens(ctx context.Context, tokens *gateway.SecretTokenStore) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		n, err := tokens.CollectExpired(ctx)
		if err != nil {
			slog.Warn("collect expired tokens", "err", err)
		} else if n > 0 {
			slog.Info("deleted expired tokens", "count", n)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func splitList(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// loginConfig builds the OIDC login; nil when no issuer is configured.
func loginConfig(ctx context.Context, o options, tokens gateway.TokenStore) (*gateway.LoginConfig, error) {
	if o.issuer == "" {
		return nil, nil
	}
	if o.externalURL == "" || o.clientID == "" {
		return nil, errors.New("--oidc-issuer needs --external-url and --oidc-client-id")
	}
	ext, err := url.Parse(strings.TrimRight(o.externalURL, "/"))
	if err != nil || (ext.Scheme != "https" && ext.Scheme != "http") || ext.Host == "" || ext.Path != "" {
		return nil, fmt.Errorf("--external-url must be an http(s) URL without a path, got %q", o.externalURL)
	}
	secret := ""
	if o.clientSecretFile != "" {
		b, err := os.ReadFile(o.clientSecretFile)
		if err != nil {
			return nil, err
		}
		secret = strings.TrimSpace(string(b))
	}
	var key []byte
	if o.sessionKeyFile != "" {
		if key, err = os.ReadFile(o.sessionKeyFile); err != nil {
			return nil, err
		}
		if len(key) < 32 {
			return nil, fmt.Errorf("%s: want at least 32 bytes", o.sessionKeyFile)
		}
	} else if key, err = gateway.NewSessionKey(); err != nil {
		return nil, err
	}
	policy := gateway.Policy{AllowAny: o.allowAny, Emails: splitList(o.allowedEmails), EmailDomains: splitList(o.allowedDomains)}
	if policy.Empty() {
		return nil, errors.New("nobody may log in: pass --allowed-email-domains, --allowed-emails or --allow-any-identity")
	}
	idp, err := gateway.NewOIDCProvider(ctx, o.issuer, o.clientID, secret, ext.String()+"/auth/callback", policy)
	if err != nil {
		return nil, err
	}
	return &gateway.LoginConfig{ExternalURL: ext, Identity: idp, SessionKey: key, Tokens: tokens, TokenTTL: o.tokenTTL, ForwardedForHops: o.forwardedForHops}, nil
}
