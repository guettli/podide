# Deploying podide

Prerequisites: a cluster with [agent-sandbox](https://github.com/kubernetes-sigs/agent-sandbox)
(core and extensions controllers), a CNI that enforces NetworkPolicy, an
ingress that terminates TLS and passes WebSockets, and an OIDC provider.

## 1. Gateway secrets

```sh
ssh-keygen -t ed25519 -N "" -C podide-ca -f ssh-ca-key   # the user CA
head -c 32 /dev/urandom > session-key                    # signs cookies
kubectl create namespace podide
kubectl -n podide create secret generic podide-gateway \
  --from-file=ssh-ca-key --from-file=session-key \
  --from-literal=oidc-client-secret=...
```

Register `https://<your host>/auth/callback` as redirect URI with the OIDC
provider. `ssh-keygen` also wrote `ssh-ca-key.pub`: the CA's public key that
workspace images (or templates, via `PODIDE_SSH_USER_CA`) trust.

## 2. Gateway

`deploy/gateway` is a Kustomize base: namespaces `podide` (gateway, token
Secrets) and `podide-workspaces`, least-privilege RBAC, the Deployment, a
Service and the NetworkPolicy that lets the gateway reach workspaces on
port 2222. Add an overlay with the image tag, the OIDC arguments and an
Ingress. Do not set `namespace:` in the overlay: the base spans two
namespaces whose names also appear in arguments, RoleBindings and the
NetworkPolicy.

```yaml
# kustomization.yaml
resources:
  - https://github.com/guettli/podide//deploy/gateway?ref=v0.1.0
images:
  - name: ghcr.io/guettli/podide-gateway
    newTag: 0.1.0
patches:
  - target: {kind: Deployment, name: podide-gateway}
    patch: |
      - op: add
        path: /spec/template/spec/containers/0/args/-
        value: --external-url=https://podide.example.com
      - op: add
        path: /spec/template/spec/containers/0/args/-
        value: --oidc-issuer=https://accounts.example.com
      - op: add
        path: /spec/template/spec/containers/0/args/-
        value: --oidc-client-id=podide
      - op: add
        path: /spec/template/spec/containers/0/args/-
        value: --oidc-client-secret-file=/secrets/oidc-client-secret
      - op: add
        path: /spec/template/spec/containers/0/args/-
        value: --allowed-email-domains=example.com
```

Route the host (Ingress or Gateway API HTTPRoute) to Service
`podide-gateway` port 80; the proxy must pass WebSocket upgrades. SSH
sessions are long-lived WebSockets; the gateway pings every 30 s, so a
proxy idle timeout of 60 s or more is enough. The gateway takes the client
address from X-Forwarded-For, one hop by default (the ingress). With an L7
load balancer in front of an ingress that keeps its X-Forwarded-For, add
`--forwarded-for-hops=2`.

## 3. An environment

`deploy/example-environment` is a SandboxTemplate and a SandboxWarmPool
users can create workspaces from. Its image,
`ghcr.io/guettli/podide-example-debian`, is built from the
`devcontainer.json` there (Debian, the devcontainer base tools and the
[sshd feature](../features/src/sshd/NOTES.md)). In an overlay, set the
template's `PODIDE_SSH_USER_CA` to the gateway's CA (`GET
/api/v1/ssh/user-ca`) and pin the image version:

```yaml
# kustomization.yaml
resources:
  - https://github.com/guettli/podide//deploy/example-environment?ref=v0.2.0
images:
  - name: ghcr.io/guettli/podide-example-debian
    newTag: 0.2.0
patches:
  - target: {kind: SandboxTemplate, name: debian}
    patch: |
      - op: replace
        path: /spec/podTemplate/spec/containers/0/env/2/value
        value: ssh-ed25519 AAAA... podide-ca
```

For your own images, add the feature to their `devcontainer.json`.

Annotations on the SandboxWarmPool describe the environment to clients:

| Annotation | Meaning |
|---|---|
| `podide.sharedinbox.de/description` | shown by `podide environments` |
| `podide.sharedinbox.de/ssh-user` | the image's login user (e.g. `vscode`); the VS Code extension connects as this user |
| `podide.sharedinbox.de/folder` | the folder the IDE opens (e.g. `/workspaces`, where the example keeps work) |

A workspace copies `ssh-user` and `folder` when it is created, so later
changes to the pool do not affect existing workspaces.

Workspaces are ephemeral: the example keeps the sshd host key and
`/workspaces` in emptyDirs, which survive container restarts but not the
pod. Keep work in git, or add `volumeClaimTemplates` to the template.
The example's `vscode` user has passwordless sudo, so it is root in its
container; isolate workspaces with a sandboxing runtime such as gVisor
(`runtimeClassName`).

Network: the gateway's NetworkPolicy lets only the gateway reach port 2222
of workspaces. What workspaces themselves may reach is up to the cluster;
agent-sandbox's default policy allows the public internet but not
cluster-internal addresses. If your nodes have public IPs, that includes
the Kubernetes API server (workspaces have no ServiceAccount token, so it
answers 401) and node ports: deny the node addresses in an egress policy
if that matters to you.

## 4. Use it

```sh
podide login --server https://podide.example.com
podide environments
podide workspace create dev --environment debian
ssh vscode@podide.example.com--dev
```

Or open `https://podide.example.com/` in a browser: it lists your
workspaces with links that open them in VS Code (Remote-SSH, after
`podide login`), and creates and deletes workspaces.
