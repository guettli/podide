package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/guettli/podide/internal/client"
)

// apiFlags are the flags every API command takes.
type apiFlags struct {
	server, tokenFile, prefix string
}

func (f *apiFlags) add(cmd *cobra.Command) {
	cmd.Flags().StringVar(&f.server, "server", os.Getenv(client.EnvServer), "gateway URL; default: $"+client.EnvServer)
	cmd.Flags().StringVar(&f.tokenFile, "token-file", "", "file holding the API token; default: ~/.config/podide/tokens/<host>")
}

func (f *apiFlags) api() (*client.API, error) { return client.NewAPI(f.server, f.tokenFile) }

func newEnvironmentsCmd() *cobra.Command {
	var f apiFlags
	cmd := &cobra.Command{
		Use:     "environments",
		Aliases: []string{"envs"},
		Short:   "List the environments workspaces can be created from",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			api, err := f.api()
			if err != nil {
				return err
			}
			envs, err := api.Environments(cmd.Context())
			if err != nil {
				return err
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "NAME\tDESCRIPTION")
			for _, e := range envs {
				_, _ = fmt.Fprintf(tw, "%s\t%s\n", e.Name, e.Description)
			}
			return tw.Flush()
		},
	}
	f.add(cmd)
	return cmd
}

func newWorkspaceCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:     "workspace",
		Aliases: []string{"ws"},
		Short:   "Create, list and delete your workspaces",
	}
	cmd.AddCommand(newWorkspaceListCmd(), newWorkspaceCreateCmd(), newWorkspaceDeleteCmd())
	return cmd
}

func newWorkspaceListCmd() *cobra.Command {
	var f apiFlags
	cmd := &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List your workspaces",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			api, err := f.api()
			if err != nil {
				return err
			}
			list, err := api.Workspaces(cmd.Context())
			if err != nil {
				return err
			}
			tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 4, 2, ' ', 0)
			_, _ = fmt.Fprintln(tw, "NAME\tENVIRONMENT\tSTATUS\tSSH HOST")
			for _, w := range list {
				status := "ready"
				switch {
				case w.Deleting:
					status = "deleting"
				case !w.Ready:
					status = "not ready"
					if w.Reason != "" {
						status += " (" + w.Reason + ")"
					}
				}
				_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s--%s\n", w.Name, w.Environment, status, f.prefix, w.Name)
			}
			return tw.Flush()
		},
	}
	f.add(cmd)
	cmd.Flags().StringVar(&f.prefix, "alias-prefix", client.DefaultAliasPrefix, "host alias prefix of the ssh config")
	return cmd
}

func newWorkspaceCreateCmd() *cobra.Command {
	var f apiFlags
	var env string
	cmd := &cobra.Command{
		Use:   "create [name] --environment <env>",
		Short: "Create a workspace (without a name, the gateway picks one)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := ""
			if len(args) == 1 {
				name = args[0]
			}
			api, err := f.api()
			if err != nil {
				return err
			}
			w, err := api.Create(cmd.Context(), name, env)
			if err != nil {
				return err
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Created %s. It starts in the background (see podide workspace list).\n"+
				"Connect with ssh <login>@%s--%s, where <login> is the user of the environment's image (often vscode).\n", w.Name, f.prefix, w.Name)
			return nil
		},
	}
	f.add(cmd)
	cmd.Flags().StringVarP(&env, "environment", "e", "", "environment to create it from (see podide environments)")
	cmd.Flags().StringVar(&f.prefix, "alias-prefix", client.DefaultAliasPrefix, "host alias prefix of the ssh config")
	_ = cmd.MarkFlagRequired("environment")
	return cmd
}

func newWorkspaceDeleteCmd() *cobra.Command {
	var f apiFlags
	var yes bool
	cmd := &cobra.Command{
		Use:     "delete <name>",
		Aliases: []string{"rm"},
		Short:   "Delete a workspace and everything in it, including its volumes",
		Args:    cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			api, err := f.api()
			if err != nil {
				return err
			}
			if !yes {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Delete workspace %s and all its files? Type its name to confirm: ", name)
				answer, _ := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
				if strings.TrimSpace(answer) != name {
					return errors.New("not confirmed; nothing deleted")
				}
			}
			if err := api.Delete(cmd.Context(), name); err != nil {
				return err
			}
			// A new workspace under this name gets a new host key: forget the
			// old one, so ssh does not refuse it. Best effort.
			if home, err := os.UserHomeDir(); err == nil {
				_ = exec.CommandContext(cmd.Context(), "ssh-keygen", "-R", f.prefix+"--"+name,
					"-f", filepath.Join(home, ".ssh", "known_hosts_podide")).Run()
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Deleting %s; its pod and volumes go away in the background.\n", name)
			return nil
		},
	}
	f.add(cmd)
	cmd.Flags().BoolVarP(&yes, "yes", "y", false, "do not ask for confirmation")
	cmd.Flags().StringVar(&f.prefix, "alias-prefix", client.DefaultAliasPrefix, "host alias prefix of the ssh config")
	return cmd
}
