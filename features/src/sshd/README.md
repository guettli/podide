# podide sshd (devcontainer feature)

OpenSSH server for [podide](https://github.com/guettli/podide) workspaces. It
runs as the workspace user on port 2222 and accepts only SSH certificates
from the podide gateway's CA whose principal is the workspace owner's. There
is no `authorized_keys` and no password login.

## Use

Add the feature with the gateway's CA key
(`curl https://<gateway>/api/v1/ssh/user-ca`):

```jsonc
// .devcontainer/devcontainer.json
{
  "image": "mcr.microsoft.com/devcontainers/base:debian",
  "features": {
    "ghcr.io/guettli/podide/sshd:0": {
      "userCaKey": "ssh-ed25519 AAAA... podide-ca"
    }
  }
}
```

In the workspace's `SandboxTemplate`:

- run `/usr/local/libexec/podide-sshd-prepare` as root before the workspace
  user starts (with envbuilder: `ENVBUILDER_SETUP_SCRIPT`), and
- run `/usr/local/bin/podide-sshd` as the workspace user, as the main
  process or next to it (with envbuilder: `ENVBUILDER_INIT_SCRIPT`),
- set `envVarsInjectionPolicy: Allowed` (and no `envFrom` on the first
  container) or `Overrides`: the gateway passes the owner's principal as
  `PODIDE_SSH_PRINCIPALS` in the claim.

## Environment

| Variable | Meaning |
|---|---|
| `PODIDE_SSH_PRINCIPALS` | principals that may log in; set by the gateway |
| `PODIDE_SSH_USER_CA` | CA public key; overrides the build option |
| `PODIDE_SSHD_PORT` | listen port, default 2222 |
| `PODIDE_SSHD_DIR` | host key and generated config, default `$HOME/.podide-sshd` |

Sessions inherit the launcher's environment. The version banner carries
`podide-user=<login>`.
