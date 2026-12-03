# podide

Open your **local desktop IDE** (VS Code, Cursor, JetBrains Gateway, plain
`ssh`) in a workspace pod on Kubernetes. Workspaces are
[agent-sandbox](https://github.com/kubernetes-sigs/agent-sandbox) `Sandbox`es;
developers need no open SSH port and no cluster credentials.

Status: early development. See [PLAN.md](PLAN.md).

## Development

```sh
mise install      # go, golangci-lint, prek
mise run setup    # install the git hook
mise run check    # run every check CI runs
```
