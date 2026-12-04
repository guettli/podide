package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/guettli/podide/internal/client"
)

// loginResult is login's last JSON line.
type loginResult struct {
	Name        string `json:"name"`
	TokenFile   string `json:"tokenFile"`
	AliasPrefix string `json:"aliasPrefix,omitempty"` // set when the ssh config was written
}

func newLoginCmd() *cobra.Command {
	var opts client.LoginOptions
	var prefix string
	var noSSHConfig, jsonOut bool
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
			// With --json, stdout carries one JSON object per line: first
			// {"verificationUrl","userCode"}, then the result. Human text
			// goes to stderr.
			human := out
			if jsonOut {
				human = cmd.ErrOrStderr()
				enc := json.NewEncoder(out)
				opts.OnCode = func(verificationURL, userCode string) {
					_ = enc.Encode(map[string]string{"verificationUrl": verificationURL, "userCode": userCode})
				}
			}
			u, err := client.ParseServer(opts.Server)
			if err != nil {
				return err
			}
			if prefix == "" {
				prefix = client.AliasPrefix(u)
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
			res, err := client.Login(cmd.Context(), human, opts)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(human, "\nSigned in as %s. Token written to %s.\n", res.Name, res.TokenFile)
			if _, err := client.RefreshCert(cmd.Context(), client.CertOptions{
				Server: u.String(), TokenFile: opts.TokenFile, Force: true,
			}); err != nil {
				// Not fatal: the ssh config renews it before each connection.
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Warning: no SSH certificate yet (%v); ssh will retry.\n", err)
			}
			result := loginResult{Name: res.Name, TokenFile: res.TokenFile}
			if !noSSHConfig {
				home, err := os.UserHomeDir()
				if err != nil {
					return err
				}
				sshDir := filepath.Join(home, ".ssh")
				if _, err := client.WriteSSHConfig(sshDir, prefix, block); err != nil {
					return fmt.Errorf("ssh config: %w", err)
				}
				result.AliasPrefix = prefix
				_, _ = fmt.Fprintf(human, "ssh config for %s--* written to %s.\nConnect with: ssh <user>@%s--<workspace>\n",
					prefix, filepath.Join(sshDir, "podide", "config"), prefix)
			}
			if jsonOut {
				return json.NewEncoder(out).Encode(result)
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&opts.Server, "server", os.Getenv(client.EnvServer), "gateway URL; default: $"+client.EnvServer)
	f.StringVar(&opts.TokenFile, "token-file", "", "where to write the token; default: ~/.config/podide/tokens/<host>")
	f.StringVar(&prefix, "alias-prefix", "", "host alias prefix for the ssh config; default: the gateway's host name")
	f.BoolVar(&noSSHConfig, "no-ssh-config", false, "only store the token")
	f.StringVar(&opts.Client, "client", "", "name shown on the approval page; default: this host's name")
	f.BoolVar(&jsonOut, "json", false, "print the code and the result as JSON lines (for tools such as the VS Code extension)")
	return cmd
}
