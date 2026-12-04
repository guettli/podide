package main

import (
	"os"

	"github.com/spf13/cobra"

	"github.com/guettli/podide/internal/client"
)

func newSSHProxyCmd() *cobra.Command {
	var (
		opts        client.ProxyOptions
		hostAlias   string
		aliasPrefix string
	)
	cmd := &cobra.Command{
		Use:   "ssh-proxy (<workspace> | --host-alias <prefix>--<workspace>)",
		Short: "Connect stdin/stdout to a workspace's sshd (ssh ProxyCommand)",
		Long: "Opens the gateway's tunnel to a workspace's sshd and relays stdin and\n" +
			"stdout, for use as an OpenSSH ProxyCommand. `podide config-ssh` writes\n" +
			"the matching ~/.ssh/config block, which passes the alias with\n" +
			"--host-alias %n.",
		Args: func(cmd *cobra.Command, args []string) error {
			if hostAlias != "" {
				return cobra.NoArgs(cmd, args)
			}
			return cobra.ExactArgs(1)(cmd, args)
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			var ws string
			if hostAlias != "" {
				prefix, err := client.ResolvePrefix(aliasPrefix, opts.Server)
				if err != nil {
					return err
				}
				if ws, err = client.ParseHostAlias(hostAlias, prefix); err != nil {
					return err
				}
			} else {
				ws = args[0]
			}
			opts.Progress = cmd.ErrOrStderr()
			return client.Proxy(cmd.Context(), os.Stdin, os.Stdout, ws, opts)
		},
	}
	f := cmd.Flags()
	f.StringVar(&opts.Server, "server", os.Getenv(client.EnvServer), "gateway URL, e.g. https://podide.example.com; default: $"+client.EnvServer)
	f.StringVar(&opts.TokenFile, "token-file", "", "file holding the API token; default: ~/.config/podide/tokens/<host>")
	f.StringVar(&hostAlias, "host-alias", "", "ssh host alias <prefix>--<workspace> naming the target (pass %n)")
	f.StringVar(&aliasPrefix, "alias-prefix", "", "prefix of --host-alias; give each gateway its own; default: the gateway's host name")
	return cmd
}
