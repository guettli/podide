# podide for VS Code

Open a workspace pod on Kubernetes in VS Code with Remote-SSH: click a
link, approve the login in your browser, code. Workspaces are
[agent-sandbox](https://github.com/kubernetes-sigs/agent-sandbox) sandboxes
behind a [podide](https://github.com/guettli/podide) gateway; you need no
open SSH port and no cluster credentials.

## Use

- **From a link:**
  `vscode://podide.podide/open?server=https://podide.example.com&workspace=dev`
  opens a workspace; `&environment=debian` instead of `&workspace=` creates
  one. (The gateway's own start page links to Remote-SSH directly, which
  works without this extension once `podide login` ran.)
  The first time, VS Code asks whether to trust the gateway.
- **From the command palette:** `podide: Open Workspace…`,
  `podide: Create Workspace…`, `podide: Delete Workspace…`,
  `podide: Sign In to a Gateway…`.

When a gateway needs a login, the extension opens its login page in your
browser and shows a code; check that the browser shows the same code and
approve.

## What it does on your machine

- Installs the [podide CLI](https://github.com/guettli/podide) of the same
  release into VS Code's extension storage, after checking the download
  against the SHA-256 built into the extension. Set `podide.cliPath` to use
  your own CLI instead.
- The CLI keeps an API token per gateway in `~/.config/podide/tokens/`, its
  own SSH key in `~/.config/podide/`, and short-lived SSH certificates.
- It writes one block per gateway to `~/.ssh/podide/config` and adds
  `Include podide/config` to `~/.ssh/config`. Hosts are named
  `<gateway host>--<workspace>`, e.g. `podide.example.com--dev`, so you can
  also `ssh vscode@podide.example.com--dev`.

Requires a Remote-SSH extension: Microsoft's Remote - SSH in VS Code,
Open Remote - SSH in VSCodium; Cursor's own works, too.

## Settings

| Setting | Default | |
|---|---|---|
| `podide.cliPath` | empty | path to a `podide` binary; empty: the CLI this extension installs |

Logs: `podide: Show Log`.
