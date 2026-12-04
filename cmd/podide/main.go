// Command podide is the developer-machine client: it signs in to a
// podide-gateway and connects ssh (and so VS Code Remote-SSH) to workspaces.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/guettli/podide/internal/client"
	"github.com/guettli/podide/internal/version"
)

func newRootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:           "podide",
		Short:         "Open your local IDE in a Kubernetes workspace pod",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(newLoginCmd(), newEnvironmentsCmd(), newWorkspaceCmd(), newSSHProxyCmd(), newSSHCertCmd(), newConfigSSHCmd())
	root.AddCommand(&cobra.Command{
		Use:   "version",
		Short: "Print the version",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) {
			_, _ = fmt.Fprintln(cmd.OutOrStdout(), version.Version)
		},
	})
	return root
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := newRootCmd().ExecuteContext(ctx); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "podide:", err)
		stop()
		os.Exit(exitCode(err))
	}
}

// exitSignIn is the exit code when the user has to run podide login
// first (no token, or the gateway rejected it). Tools such as the VS
// Code extension start a login on it.
const exitSignIn = 3

func exitCode(err error) int {
	if errors.Is(err, client.ErrNoToken) || errors.Is(err, client.ErrUnauthorized) {
		return exitSignIn
	}
	return 1
}
