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
ssh vscode@podide.example.com--my-workspace
```

`login` shows a code; open the printed URL, sign in with your identity
provider, check the code and approve. The token lands in
`~/.config/podide/tokens/<host>`, and `login` runs `config-ssh`, which
writes a `Host <host>--*` block to `~/.ssh/podide/config` and adds
`Include podide/config` at the top of `~/.ssh/config`. The block's
`ProxyCommand` runs `podide ssh-proxy`, which tunnels ssh through the gateway
(HTTPS/WebSocket). VS Code Remote-SSH uses the same host alias. The alias
prefix is the gateway's host name (`--alias-prefix` overrides it), so
several gateways do not clash. (Before v0.4.0 it was `podide`: old
`podide--*` blocks in `~/.ssh/podide/config` keep working; delete them
when you no longer need them.)

A workspace page link opens the environment's folder (the `folder`
annotation, or `/`) as the environment's user (the `ssh-user`
annotation); without that annotation the page shows no link.

`login`, `environments` and `workspace list|create` take `--json` for tools
such as the VS Code extension; `login --json` prints the code as one JSON
line and the result as another. With `--json`, stdout carries only JSON;
on failure podide prints the error to stderr and exits non-zero: 3 means
"run podide login" (no token, or the gateway rejected it), 1 anything else.

## VS Code

No podide extension needed: after `podide login`, VS Code's
[Remote - SSH](https://marketplace.visualstudio.com/items?itemName=ms-vscode-remote.remote-ssh)
extension reaches every workspace (*Connect to Host…*,
`vscode@podide.example.com--dev`). The gateway's start page
(`https://podide.example.com/`) lists your workspaces with *Open in VS
Code* links (`vscode://vscode-remote/ssh-remote+…`) and lets you create
and delete workspaces in the browser.

The optional extension `podide.podide` ([extension/](extension/README.md))
also does the setup: it installs the CLI, runs the login (it opens the
browser) and opens or creates workspaces from the command palette or from
`vscode://podide.podide/open?…` links.
Until it is on the Marketplace, install the `.vsix` from a GitHub release
(Extensions view, `…` menu, *Install from VSIX…*).

## Development

```sh
mise install      # go, node, golangci-lint, prek
mise run setup    # install the git hook
mise run check    # run every check CI runs
mise run snapshot # build release artifacts into dist/
```

Release: `git tag vX.Y.Z && git push origin vX.Y.Z` on a commit of main;
the release workflow runs the checks and publishes the binaries (with build
provenance), the gateway image, the sshd feature and the VS Code extension
(`.vsix` on the release; to the Marketplace and Open VSX when the
repository secrets `VSCE_PAT` and `OVSX_PAT` are set). The example
workspace image `podide-example-debian` is built by its own workflow.
When a new ghcr package appears (`podide-gateway`, `podide/sshd`,
`podide-example-debian`), check that it can be pulled anonymously; if it
started private, make it public in its package settings.

The gateway image runs as uid 65532 and listens on :8080 (`-listen`). Mount
its secrets (CA key, OIDC client secret, session key) readable for that uid,
e.g. with `fsGroup: 65532` when using `defaultMode: 0400`.
