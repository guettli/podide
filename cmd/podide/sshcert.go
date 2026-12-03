package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	"github.com/guettli/podide/internal/client"
)

func newSSHCertCmd() *cobra.Command {
	var opts client.CertOptions
	var force bool
	cmd := &cobra.Command{
		Use:   "ssh-cert",
		Short: "Renew podide's SSH certificate for a gateway when it expires soon",
		Long: "Makes sure ~/.config/podide/certs/<host>-cert.pub holds a certificate for\n" +
			"podide's key that is valid for at least another hour, fetching a new\n" +
			"one from the gateway otherwise. The ssh config runs it (Match exec)\n" +
			"before every connection to a workspace.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if opts.TokenFile != "" {
				var err error
				if opts.TokenFile, err = filepath.Abs(opts.TokenFile); err != nil {
					return err
				}
			}
			opts.MinValid = time.Hour
			if force {
				opts.MinValid = 1000 * 24 * time.Hour
			}
			fetched, err := client.RefreshCert(cmd.Context(), opts)
			if err != nil {
				return err
			}
			if fetched && force {
				_, _ = fmt.Fprintln(cmd.OutOrStdout(), "New certificate stored.")
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&opts.Server, "server", os.Getenv(client.EnvServer), "gateway URL; default: $"+client.EnvServer)
	f.StringVar(&opts.TokenFile, "token-file", "", "file holding the API token; default: ~/.config/podide/tokens/<host>")
	f.BoolVar(&force, "force", false, "fetch a new certificate even if the current one is still valid")
	return cmd
}
