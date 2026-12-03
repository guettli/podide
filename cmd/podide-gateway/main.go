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
	"os"
	"os/signal"
	"syscall"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"
	ctrl "sigs.k8s.io/controller-runtime/pkg/client/config"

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
	tokensFile := flag.String("tokens-file", "", `file of "<sha256-hex> <owner>" lines (development auth until OIDC)`)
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
	if *tokensFile == "" {
		return errors.New("no authentication: pass --tokens-file")
	}
	auth, err := gateway.LoadStaticTokens(*tokensFile)
	if err != nil {
		return err
	}
	restCfg, err := ctrl.GetConfig()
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
	g := gateway.New(gateway.Config{
		Auth:       auth,
		Workspaces: &workspace.Store{Client: kc, Namespace: *namespace},
		SSHPort:    *sshPort,
	})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv := &http.Server{Addr: *listen, Handler: g, ReadHeaderTimeout: 10 * time.Second}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	slog.Info("podide-gateway listening", "addr", *listen, "namespace", *namespace, "version", version.Version)
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	// Open tunnels are hijacked connections: Shutdown does not wait for
	// them, they end with the process.
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return srv.Shutdown(sctx)
}
