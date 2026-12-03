package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/guettli/podide/internal/client"
)

func newLoginCmd() *cobra.Command {
	var opts client.LoginOptions
	var prefix string
	var noSSHConfig bool
	cmd := &cobra.Command{
		Use:   "login",
		Short: "Sign in to a gateway and set up ssh for its workspaces",
		Long: "Starts a login on the gateway and shows a code. Open the URL it prints,\n" +
			"sign in, check the code and approve. podide then stores a token in\n" +
			"~/.config/podide/tokens/<host> and, unless --no-ssh-config, runs\n" +
			"config-ssh for the gateway.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out := cmd.OutOrStdout()
			u, err := client.ParseServer(opts.Server)
			if err != nil {
				return err
			}
			if opts.TokenFile != "" {
				if opts.TokenFile, err = filepath.Abs(opts.TokenFile); err != nil {
					return err
				}
			}
			// Check the ssh config can be written before the user approves.
			var block string
			if !noSSHConfig {
				if block, err = sshBlock(u, prefix, opts.TokenFile); err != nil {
					return err
				}
			}
			res, err := client.Login(cmd.Context(), out, opts)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(out, "\nSigned in as %s. Token written to %s.\n", res.Name, res.TokenFile)
			if _, err := client.RefreshCert(cmd.Context(), client.CertOptions{
				Server: u.String(), TokenFile: opts.TokenFile, Force: true,
			}); err != nil {
				// Not fatal: the ssh config renews it before each connection.
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Warning: no SSH certificate yet (%v); ssh will retry.\n", err)
			}
			if noSSHConfig {
				return nil
			}
			home, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			sshDir := filepath.Join(home, ".ssh")
			if _, err := client.WriteSSHConfig(sshDir, prefix, block); err != nil {
				return fmt.Errorf("ssh config: %w", err)
			}
			_, _ = fmt.Fprintf(out, "ssh config for %s--* written to %s.\nConnect with: ssh <user>@%s--<workspace>\n",
				prefix, filepath.Join(sshDir, "podide", "config"), prefix)
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&opts.Server, "server", os.Getenv(client.EnvServer), "gateway URL; default: $"+client.EnvServer)
	f.StringVar(&opts.TokenFile, "token-file", "", "where to write the token; default: ~/.config/podide/tokens/<host>")
	f.StringVar(&prefix, "alias-prefix", client.DefaultAliasPrefix, "host alias prefix for the ssh config")
	f.BoolVar(&noSSHConfig, "no-ssh-config", false, "only store the token")
	return cmd
}
