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
	"github.com/guettli/podide/internal/version"
	"github.com/guettli/podide/internal/workspace"
)

func main() {
	if err := run(); err != nil {
		slog.Error("podide-gateway", "err", err)
		os.Exit(1)
	}
}

func run() error {
	listen := flag.String("listen", ":8080", "HTTP listen address")
	namespace := flag.String("namespace", os.Getenv("POD_NAMESPACE"), "namespace of the workspaces' SandboxClaims; default: $POD_NAMESPACE")
	tokensFile := flag.String("tokens-file", "", `optional file of "<sha256-hex> <owner>" lines (static tokens, e.g. for CI)`)
	externalURL := flag.String("external-url", "", "public URL of the gateway, e.g. https://podide.example.com")
	issuer := flag.String("oidc-issuer", "", "OIDC issuer URL")
	clientID := flag.String("oidc-client-id", "", "OIDC client ID")
	clientSecretFile := flag.String("oidc-client-secret-file", "", "file holding the OIDC client secret")
	sessionKeyFile := flag.String("session-key-file", "", "file with at least 32 bytes that sign session cookies; default: a random key (sessions end on restart)")
	tokenNamespace := flag.String("token-namespace", "", "namespace of the Secrets holding API tokens; default: --namespace")
	tokenTTL := flag.Duration("token-ttl", 30*24*time.Hour, "lifetime of tokens issued by podide login")
	sshPort := flag.Int("ssh-port", gateway.DefaultSSHPort, "sshd port in workspace pods")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(version.Version)
		return nil
	}
	if *namespace == "" {
		return errors.New("no namespace: pass --namespace or set $POD_NAMESPACE")
	}
	if *tokenNamespace == "" {
		*tokenNamespace = *namespace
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
	tokens := &gateway.SecretTokenStore{Client: kc, Namespace: *tokenNamespace}
	auth := gateway.Authenticators{gateway.TokenAuth{Store: tokens}}
	if *tokensFile != "" {
		st, err := gateway.LoadStaticTokens(*tokensFile)
		if err != nil {
			return err
		}
		auth = append(auth, st)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	login, err := loginConfig(ctx, *externalURL, *issuer, *clientID, *clientSecretFile, *sessionKeyFile, tokens, *tokenTTL)
	if err != nil {
		return err
	}
	if login == nil && *tokensFile == "" {
		return errors.New("no way to authenticate: pass --oidc-issuer (with --external-url, --oidc-client-id) or --tokens-file")
	}
	g := gateway.New(gateway.Config{
		Auth:       auth,
		Workspaces: &workspace.Store{Client: kc, Namespace: *namespace},
		SSHPort:    *sshPort,
		Login:      login,
	})

	// No ReadTimeout/WriteTimeout: tunnels are long-lived hijacked
	// connections; the WebSocket ping bounds dead ones.
	srv := &http.Server{Addr: *listen, Handler: g, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	slog.Info("podide-gateway listening", "addr", *listen, "namespace", *namespace, "version", version.Version)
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

// loginConfig builds the OIDC login; nil when no issuer is configured.
func loginConfig(ctx context.Context, externalURL, issuer, clientID, secretFile, keyFile string, tokens gateway.TokenStore, ttl time.Duration) (*gateway.LoginConfig, error) {
	if issuer == "" {
		return nil, nil
	}
	if externalURL == "" || clientID == "" {
		return nil, errors.New("--oidc-issuer needs --external-url and --oidc-client-id")
	}
	ext, err := url.Parse(strings.TrimRight(externalURL, "/"))
	if err != nil || (ext.Scheme != "https" && ext.Scheme != "http") || ext.Host == "" || ext.Path != "" {
		return nil, fmt.Errorf("--external-url must be an http(s) URL without a path, got %q", externalURL)
	}
	secret := ""
	if secretFile != "" {
		b, err := os.ReadFile(secretFile)
		if err != nil {
			return nil, err
		}
		secret = strings.TrimSpace(string(b))
	}
	var key []byte
	if keyFile != "" {
		if key, err = os.ReadFile(keyFile); err != nil {
			return nil, err
		}
		if len(key) < 32 {
			return nil, fmt.Errorf("%s: want at least 32 bytes", keyFile)
		}
	} else if key, err = gateway.NewSessionKey(); err != nil {
		return nil, err
	}
	idp, err := gateway.NewOIDCProvider(ctx, issuer, clientID, secret, ext.String()+"/auth/callback")
	if err != nil {
		return nil, err
	}
	return &gateway.LoginConfig{ExternalURL: ext, Identity: idp, SessionKey: key, Tokens: tokens, TokenTTL: ttl}, nil
}
