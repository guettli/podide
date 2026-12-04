# podide – Plan

podide opens your **local desktop IDE** (VS Code, Cursor, JetBrains Gateway,
plain `ssh`) in a workspace pod on Kubernetes. Workspaces are
[agent-sandbox](https://github.com/kubernetes-sigs/agent-sandbox) `Sandbox`es.
Developers need no open SSH port and no cluster credentials: they connect
through an HTTPS gateway that checks who they are and which workspaces they
own.

Status: planning. The core (gateway tunnel, CLI, sshd feature) exists in
[agentloop](https://github.com/guettli/agentloop) and will be extracted and
generalised; podide itself does not depend on agentloop.

## 1. Scope

In scope:

- Create, list, pause, resume and delete workspaces from a `SandboxTemplate`.
- Connect a desktop IDE via Remote-SSH, in one click from a link.
- Login via any OIDC provider; users reach only their own workspaces.
- SSH stays end-to-end encrypted between client and the sshd in the pod; the
  gateway only relays bytes.

Out of scope:

- Web IDEs (code-server, openvscode-server).
- An own environment model (no Terraform). The `SandboxTemplate` defines the
  environment.
- Building images. Users bring an image (their CI, a devcontainer prebuild, …)
  that contains the podide sshd feature.
- Workloads other than agent-sandbox `Sandbox`es (no plain Pods or
  Deployments).
- A platform in the style of Coder: no database if it can be avoided, no
  WireGuard mesh.

## 2. Architecture

```
VS Code ─Remote-SSH─▶ ssh ─ProxyCommand: podide ssh-proxy─▶ HTTPS/WebSocket
   │                                                          │
   └─ extension (link, login, ssh config)                     ▼
                                       podide-gateway (Deployment in the cluster)
                                         OIDC, tokens, SSH CA, owner check, wake-up
                                                          │ TCP
                                                          ▼
                                    Sandbox pod: sshd on :2222 (devcontainer feature)
```

| Component | Content | Starting point in agentloop |
|---|---|---|
| **podide-gateway** (Go) | HTTPS API, OIDC login, device login for the CLI, API tokens with scope `ssh`, SSH CA, WebSocket→TCP relay to the pod, workspace management, idle detection | `internal/webui/apiv1_ssh.go`, `apiv1_workspaces.go`, `workspace_idle.go`, `internal/k8s/workspace_claims.go`, `workspace_suspend.go`, `workspace_ssh.go` |
| **podide CLI** (Go) | `login`, `ssh-proxy`, `config-ssh` (writes `~/.ssh/podide/config` plus one `Include` line in `~/.ssh/config`) | `internal/devclient` |
| **sshd feature** | Devcontainer feature `ghcr.io/guettli/podide/sshd` (`features/src/sshd`): rootless OpenSSH on 2222, no `tty` group, `TrustedUserCAKeys` + `AuthorizedPrincipalsFile` from `PODIDE_SSH_PRINCIPALS`, no `authorized_keys` | `internal/devcontainersshd`, `contrib/devcontainer-feature` |
| **VS Code extension** `podide.podide` (`extension/`) | Needs a Remote-SSH extension. Handles `vscode://podide.podide/open?…`, installs the CLI of its own release (checked against SHA-256 built into the extension), drives `podide login --json`, writes the ssh config, opens `vscode-remote://ssh-remote+…` | new |
| **Minimal web pages** (served by the gateway) | Login, device-login approval, workspace list with "Open in VS Code" | new |

## 3. Design decisions

### 3.1 State lives in Kubernetes objects

- A workspace is a `SandboxClaim` labelled `podide.sharedinbox.de/workspace=true`
  and annotated `podide.sharedinbox.de/owner=<issuer>#<sub>`.
- In agent-sandbox v1beta1 a claim references a `SandboxWarmPool`, which
  references the `SandboxTemplate`. Environments offered to users are warm
  pools labelled `podide.sharedinbox.de/enabled=true`.
- The claim's status mirrors the Pod IPs, so the gateway needs no access to
  Pods.
- The gateway passes the owner's SSH principal to the workspace as
  `PODIDE_SSH_PRINCIPALS` in the claim's `spec.env`. The SandboxTemplate
  must set `envVarsInjectionPolicy: Allowed`; agent-sandbox puts the
  variable into the first container. A claim with env always cold-starts
  (no warm pod is taken); per-owner warm pods are a later optimisation.
- API tokens are stored hashed (Secret first, maybe a CRD later).
- No database; everything fits GitOps. Revisit only if token volume demands it.

### 3.2 SSH certificates, not uploaded keys

- The sshd in the pod trusts only the podide CA (`TrustedUserCAKeys`); there
  is no `authorized_keys`.
- On login the gateway signs the user's public key for a short time (e.g.
  16 h). The certificate's principal is the owner's identity, and each
  workspace's sshd accepts only its owner's principal
  (`AuthorizedPrincipalsFile`, set when the claim is created). So the owner
  check does not rest on the gateway alone: a stale pod IP in a claim's
  status (it is eventually consistent, and IPs are reused) cannot log a
  user into someone else's pod.
- The CLI keeps its own key (`~/.config/podide/id_ed25519`; the user's
  keys are not touched) and the certificate per gateway in
  `~/.config/podide/certs/`, referenced by `IdentityFile`,
  `CertificateFile` and `IdentitiesOnly` in the generated ssh config.
- Benefits: new keys work on existing workspaces at once, no long-lived keys
  inside pods, revocation by expiry.
- The CA private key lives in a Secret of the gateway; rotation keeps the old
  CA public key trusted for one certificate lifetime.
- Host certificates, too: the gateway signs each workspace's host key, and
  `config-ssh` writes `@cert-authority <prefix>--* <CA>` into
  `~/.ssh/known_hosts_podide`. A workspace recreated under the same name
  (new host key) then does not trip "REMOTE HOST IDENTIFICATION HAS
  CHANGED", and `accept-new` (trust on first use) is no longer needed.
- Renewal: ssh loads the certificate *before* it starts the ProxyCommand
  (verified with OpenSSH 10.2), so `ssh-proxy` cannot renew it in time.
  Instead the config has `Match host <prefix>--* exec "podide ssh-cert …"`:
  ssh runs it while reading its config, only for workspace hosts, and it
  fetches a new certificate when less than an hour is left.
- The workspace learns its owner's principal from the claim (an env var
  set when podide creates the claim) and writes it to the
  `AuthorizedPrincipalsFile`; the gateway serves the CA's public key at
  `/api/v1/ssh/user-ca`.

### 3.3 Identity: generic OIDC client

- The gateway is a plain OIDC client: Dex, Keycloak, Google, GitHub (via
  Dex), …
- The owner of a workspace is the pair (issuer, subject).
- The CLI gets its token through a device login approved in the browser; it
  works over ssh, too. Pending device logins live in the gateway's memory,
  so the gateway runs as a single replica until they move to the cluster.
- API tokens are Secrets named after the token's hash, in the gateway's own
  namespace (apart from the workspaces); an hourly loop deletes expired
  ones (`list`, `delete`). Revoke a token by deleting its Secret; a page to
  list and revoke your own tokens comes later. The browser session is an
  HMAC-signed cookie.
- Who may log in is explicit: verified e-mail addresses or domains, or
  `--allow-any-identity` for a private issuer. Tokens per owner and
  pending device logins per client address are rate limited; the client
  address comes from X-Forwarded-For (`--forwarded-for-hops`, default 1
  for an ingress).
- The policy is checked at login: someone removed from it keeps a session
  for up to 12 h and tokens until they expire or are deleted.

### 3.4 Network and RBAC

- The owner annotation is the root of trust: only podide may create or
  update SandboxClaims in the workspace namespace. The gateway's own Role
  needs `get` (later `create`, `list`, `delete`, `patch`) on
  `sandboxclaims` in `extensions.agents.x-k8s.io`; no access to Pods.

- A NetworkPolicy lets only the gateway reach port 2222 of workspace pods.
- VS Code downloads its server from `update.code.visualstudio.com`: allow that
  in the egress policy or document `remote.SSH.localServerDownload`.
- If sandboxes run on another cluster (e.g. Liqo virtual nodes), the
  NetworkPolicy of the source cluster is not enforced there; document it.

### 3.5 Extension safety

- Validate every value from a link strictly (workspace names are DNS labels);
  they end up in ssh config.
- Ask before trusting a gateway URL seen for the first time.
- Links never carry tokens. Token files are mode 0600.
- The extension opens the login URL in the browser only if it is on the
  gateway's origin (checked by the CLI and the extension).
- The CLI comes from the GitHub release of the extension's version; the
  archive's SHA-256 is part of the extension, so a compromised gateway or
  download cannot swap it. `podide.cliPath` overrides it and is an
  application-scope setting (a workspace's settings cannot point it at
  another binary).
- The extension drives the CLI only (`--json`, exit code 3 for "sign in");
  tokens never pass through the extension.
- Each gateway gets its own host alias prefix, its host name
  (`podide.example.com--dev`), so several gateways do not clash.

## 4. Phases

### P0 – Preparation

- Reserve the VS Code Marketplace publisher and the Open VSX namespace
  `podide` (extension ID `podide.podide`).
- Labels and annotations use the prefix `podide.sharedinbox.de/`.
- Upstream (kubernetes-sigs/agent-sandbox#2058) comes later, once podide is
  usable (after P2).

### P1 – MVP

- Extract gateway, CLI and sshd feature from agentloop; drop all agentloop
  types.
- OIDC login, device login, SSH CA and certificates, workspace
  create/list/delete, WebSocket tunnel.
- Releases with GoReleaser on GitHub (`mise use github:guettli/podide`).
- Helm chart (or Kustomize) for the gateway.
- Done when: `ssh` and VS Code Remote-SSH on Linux, macOS and Windows reach a
  gVisor sandbox, on kind and on a real cluster.

### P2 – VS Code extension

- Link handler, CLI download, login, ssh config, open; commands to
  open, create and delete workspaces (done).
- Release: the release workflow packages the `.vsix` with the CLI
  checksums, attaches it to the GitHub release and publishes it when the
  `VSCE_PAT` / `OVSX_PAT` secrets exist.
- Gateway page listing the user's workspaces with "Open in VS Code" links
  straight to Remote-SSH (`vscode://vscode-remote/ssh-remote+…`), so the
  extension is optional; create and delete in the browser (done). The CLI's
  default alias prefix is the gateway's host name, as in the extension.
- Optional: workspace tree view in the side bar.
- Publish to the Marketplace and Open VSX; test Cursor and VSCodium.
- Done when: a new user gets from "install extension" to an open workspace
  with one link and one login approval, without a terminal.

### P3 – Lifecycle and hardening

- Pause on idle, wake on connect (`ssh-proxy` waits while the workspace
  starts), warm pools.
- Audit log of connections, metrics.
- Test JetBrains Gateway.

## 5. Open questions

- Windows: the generated `ProxyCommand` and `Match exec` lines are
  verified with OpenSSH on Linux only; they need a smoke test with
  Win32-OpenSSH and VS Code. Paths are quoted only when they contain a
  space; such a path in `Match exec` needs OpenSSH 8.7 or later (Windows
  10 ships 8.1), so a user name with a space on Windows 10 is a known gap.
- CA rotation: `/api/v1/ssh/user-ca` serves one key; rotation needs the
  old and new key trusted for one certificate lifetime.

- Certificate renewal timing (see 3.2).
- Where the CA key lives long-term (Secret vs. external KMS).
- How a workspace picks its source repo/branch: template parameter, claim
  annotation, or left to the image entrypoint.
