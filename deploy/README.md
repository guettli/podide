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
provider.

## 2. Gateway

`deploy/gateway` is a Kustomize base: namespaces `podide` (gateway, token
Secrets) and `podide-workspaces`, least-privilege RBAC, the Deployment, a
Service and the NetworkPolicy that lets only the gateway reach workspaces
on port 2222. Add an overlay with the image tag, the OIDC arguments and an
Ingress:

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

The Ingress routes the host to Service `podide-gateway` port 80. SSH
sessions are long-lived WebSockets: raise the proxy's read timeout (ingress-
nginx: `nginx.ingress.kubernetes.io/proxy-read-timeout: "3600"`); the
gateway pings every 30 s. With more than one proxy hop in front of the
gateway (a cloud load balancer and an ingress), add
`--forwarded-for-hops=2`.

## 3. An environment

`deploy/example-environment` is a SandboxTemplate and a SandboxWarmPool
users can create workspaces from. Build the image from its
`devcontainer.json` (it adds the [sshd feature](../features/src/sshd/NOTES.md)
with the gateway's CA from `GET /api/v1/ssh/user-ca`), push it, and set it
in `sandboxtemplate.yaml`.

## 4. Use it

```sh
podide login --server https://podide.example.com
podide environments
podide workspace create dev --environment debian
ssh vscode@podide--dev
```
