# podide

Open your **local desktop IDE** (VS Code, Cursor, JetBrains Gateway, plain
`ssh`) in a workspace pod on Kubernetes. Workspaces are
[agent-sandbox](https://github.com/kubernetes-sigs/agent-sandbox) `Sandbox`es;
developers need no open SSH port and no cluster credentials.

Status: early development. See [PLAN.md](PLAN.md).

## Install

```sh
mise use -g github:guettli/podide   # or download from GitHub releases
```

The gateway image is `ghcr.io/guettli/podide-gateway`, the workspace sshd
feature `ghcr.io/guettli/podide/sshd` ([notes](features/src/sshd/NOTES.md)).

## Client

```sh
podide login --server https://podide.example.com
podide environments
podide workspace create my-workspace --environment go
podide workspace list
ssh vscode@podide--my-workspace
```

`login` shows a code; open the printed URL, sign in with your identity
provider, check the code and approve. The token lands in
`~/.config/podide/tokens/<host>`, and `login` runs `config-ssh`, which writes a `Host podide--*` block to `~/.ssh/podide/config` and adds
`Include podide/config` at the top of `~/.ssh/config`. The block's
`ProxyCommand` runs `podide ssh-proxy`, which tunnels ssh through the gateway
(HTTPS/WebSocket). VS Code Remote-SSH uses the same host alias.

## Development

```sh
mise install      # go, golangci-lint, prek
mise run setup    # install the git hook
mise run check    # run every check CI runs
mise run snapshot # build release artifacts into dist/
```

Release: push a tag `vX.Y.Z`; the release workflow publishes the binaries,
the gateway image and the sshd feature.
