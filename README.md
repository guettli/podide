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

`login`, `environments` and `workspace list|create` take `--json` for tools
such as the VS Code extension; `login --json` prints the code as one JSON
line and the result as another. With `--json`, stdout carries only JSON;
on failure podide prints the error to stderr and exits non-zero: 3 means
"run podide login" (no token, or the gateway rejected it), 1 anything else.

## Development

```sh
mise install      # go, golangci-lint, prek
mise run setup    # install the git hook
mise run check    # run every check CI runs
mise run snapshot # build release artifacts into dist/
```

Release: `git tag vX.Y.Z && git push origin vX.Y.Z` on a commit of main;
the release workflow runs the checks and publishes the binaries (with build
provenance), the gateway image and the sshd feature. After the very first
release, set both ghcr packages (`podide-gateway` and `podide/sshd`) to
public in their package settings: new packages start private.

The gateway image runs as uid 65532 and listens on :8080 (`-listen`). Mount
its secrets (CA key, OIDC client secret, session key) readable for that uid,
e.g. with `fsGroup: 65532` when using `defaultMode: 0400`.
