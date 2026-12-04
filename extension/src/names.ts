// Validation of everything that comes from links or the gateway. These
// values end up in ssh config, command lines and vscode-remote URIs, so
// the rules mirror the CLI's (internal/client) and are strict.

import { createHash } from "node:crypto";

const serverHostRE = /^([A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?|\[[0-9A-Fa-f:.]+\])(:[0-9]{1,5})?$/;
const serverPathRE = /^(\/[A-Za-z0-9._~-]+)*$/;
const workspaceRE = /^[a-z]([a-z0-9-]{0,38}[a-z0-9])?$/;
const environmentRE = /^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$/;
const aliasPrefixRE = /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/;
const sshUserRE = /^[a-z_][a-z0-9_-]{0,31}$/;
const folderRE = /^(\/[A-Za-z0-9_][A-Za-z0-9._-]{0,62}){1,16}$|^\/$/;
const userCodeRE = /^[A-Z0-9-]{4,16}$/;

const defaultPorts: Record<string, string> = { "https:": "443", "http:": "80" };

function isLoopback(host: string): boolean {
  return host === "localhost" || host === "[::1]" || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host);
}

/**
 * parseServer validates a gateway URL and returns its canonical form:
 * lowercase scheme and host, no default port, no trailing slash. Tokens
 * travel to it, so plain http is allowed only for loopback.
 */
export function parseServer(raw: string): string {
  const trimmed = raw.trim().replace(/\/+$/, "");
  let u: URL;
  try {
    u = new URL(trimmed);
  } catch {
    throw new Error(`not a URL: ${JSON.stringify(raw)}`);
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") {
    throw new Error(`the server must be an https URL, got ${JSON.stringify(raw)}`);
  }
  if (u.username || u.password || u.search || u.hash || trimmed.includes("?") || trimmed.includes("#")) {
    throw new Error(`the server URL must not contain user info, query or fragment: ${JSON.stringify(raw)}`);
  }
  // URL already lowercases the host and drops a default port.
  const path = u.pathname === "/" ? "" : u.pathname;
  if (!serverHostRE.test(u.host) || !serverPathRE.test(path)) {
    throw new Error(`the server URL has characters podide does not accept: ${JSON.stringify(raw)}`);
  }
  if (u.protocol === "http:" && !isLoopback(u.hostname)) {
    throw new Error(`use https for ${u.host}; plain http is only allowed for localhost`);
  }
  return `${u.protocol}//${u.host}${path}`;
}

export function validWorkspace(name: string): boolean {
  return workspaceRE.test(name) && !name.includes("--");
}

export function validEnvironment(name: string): boolean {
  return environmentRE.test(name);
}

export function validSSHUser(user: string): boolean {
  return sshUserRE.test(user);
}

export function validFolder(folder: string): boolean {
  return folderRE.test(folder);
}

export function validUserCode(code: string): boolean {
  return userCodeRE.test(code);
}

function validAliasPrefix(p: string): boolean {
  return aliasPrefixRE.test(p) && !p.includes("--");
}

/**
 * aliasPrefix is the ssh host alias prefix for a gateway: its host name
 * (plus "-<port>" for a non-default port), so several gateways do not
 * clash: `ssh vscode@podide.example.com--dev`. Hosts that cannot form a
 * prefix (IPv6, punycode with "--", a path) get "podide-<hash>".
 */
export function aliasPrefix(server: string): string {
  const u = new URL(parseServer(server));
  if (u.pathname === "/" || u.pathname === "") {
    const p = u.port && u.port !== defaultPorts[u.protocol] ? `${u.hostname}-${u.port}` : u.hostname;
    if (validAliasPrefix(p)) {
      return p;
    }
  }
  return `podide-${createHash("sha256").update(parseServer(server)).digest("hex").slice(0, 12)}`;
}

/** sameOrigin reports whether url is on server's origin. */
export function sameOrigin(server: string, url: string): boolean {
  let a: URL;
  let b: URL;
  try {
    a = new URL(parseServer(server));
    b = new URL(url);
  } catch {
    return false;
  }
  return !b.username && !b.password && a.origin === b.origin;
}

/** The parameters of a vscode://podide.podide/open link. */
export interface OpenLink {
  server: string;
  workspace?: string;
  environment?: string;
}

/**
 * parseOpenLink reads the query of vscode://podide.podide/open?server=…
 * [&workspace=…][&environment=…]. Links never carry tokens; unknown
 * parameters are ignored.
 */
export function parseOpenLink(query: string): OpenLink {
  const q = new URLSearchParams(query);
  const server = q.get("server");
  if (!server) {
    throw new Error("the link has no server");
  }
  const link: OpenLink = { server: parseServer(server) };
  const ws = q.get("workspace");
  if (ws !== null && ws !== "") {
    if (!validWorkspace(ws)) {
      throw new Error(`the link has an invalid workspace name: ${JSON.stringify(ws)}`);
    }
    link.workspace = ws;
  }
  const env = q.get("environment");
  if (env !== null && env !== "") {
    if (!validEnvironment(env)) {
      throw new Error(`the link has an invalid environment: ${JSON.stringify(env)}`);
    }
    link.environment = env;
  }
  return link;
}

/** remoteAuthority is Remote-SSH's authority for a workspace. */
export function remoteAuthority(prefix: string, workspace: string, user: string): string {
  if (!validAliasPrefix(prefix) || !validWorkspace(workspace) || !validSSHUser(user)) {
    throw new Error("invalid ssh host");
  }
  return `ssh-remote+${user}@${prefix}--${workspace}`;
}
