package main

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/guettli/podide/internal/client"
)

func newConfigSSHCmd() *cobra.Command {
	var server, prefix, tokenFile, sshDir string
	var dryRun bool
	cmd := &cobra.Command{
		Use:   "config-ssh",
		Short: "Add the ssh config block for a gateway's workspaces",
		Long: "Writes one Host <prefix>--* block for the gateway to ~/.ssh/podide/config\n" +
			"and adds \"Include podide/config\" at the top of ~/.ssh/config. Then\n" +
			"`ssh <user>@<prefix>--<workspace>` and VS Code Remote-SSH reach any\n" +
			"workspace of that gateway. Running it again replaces the block.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			u, err := client.ParseServer(server)
			if err != nil {
				return err
			}
			if tokenFile != "" {
				if tokenFile, err = filepath.Abs(tokenFile); err != nil {
					return err
				}
			}
			self, err := client.SelfCommand()
			if err != nil {
				return err
			}
			block, err := client.SSHBlock(self, u.String(), prefix, tokenFile)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if dryRun {
				_, _ = fmt.Fprint(out, block)
				return nil
			}
			if sshDir == "" {
				home, err := os.UserHomeDir()
				if err != nil {
					return err
				}
				sshDir = filepath.Join(home, ".ssh")
			}
			added, err := client.WriteSSHConfig(sshDir, prefix, block)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(out, "Wrote the block for %s--* to %s.\n", prefix, filepath.Join(sshDir, "podide", "config"))
			if added {
				_, _ = fmt.Fprintf(out, "Added \"Include podide/config\" to %s.\n", filepath.Join(sshDir, "config"))
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&server, "server", os.Getenv(client.EnvServer), "gateway URL; default: $"+client.EnvServer)
	f.StringVar(&prefix, "alias-prefix", client.DefaultAliasPrefix, "host alias prefix; give each gateway its own")
	f.StringVar(&tokenFile, "token-file", "", "token file for the ProxyCommand; default: ssh-proxy's default")
	f.StringVar(&sshDir, "ssh-dir", "", "ssh directory; default: ~/.ssh")
	f.BoolVar(&dryRun, "dry-run", false, "print the block instead of writing it")
	return cmd
}
