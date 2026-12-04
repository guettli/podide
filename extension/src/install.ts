// Installs the podide CLI this extension was released with: download the
// archive from the GitHub release, check it against the SHA-256 built into
// the extension, unpack the binary. No vscode import: tested with node.

import { createHash, randomBytes } from "node:crypto";
import { chmod, mkdir, readdir, rename, rm, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { fromTarGz, fromZip } from "./archive.ts";

export interface ReleaseInfo {
  version: string; // "" in development builds
  baseUrl: string;
  assets: Record<string, { file: string; sha256: string }>;
}

export type Fetcher = (url: string) => Promise<Buffer>;

const maxArchive = 128 << 20;

export async function httpsFetch(url: string): Promise<Buffer> {
  const resp = await fetch(url, { redirect: "follow", signal: AbortSignal.timeout(120_000) });
  if (!resp.ok) {
    throw new Error(`download ${url}: HTTP ${resp.status}`);
  }
  const len = Number(resp.headers.get("content-length") ?? "0");
  if (len > maxArchive) {
    throw new Error(`download ${url}: too large`);
  }
  const buf = Buffer.from(await resp.arrayBuffer());
  if (buf.length > maxArchive) {
    throw new Error(`download ${url}: too large`);
  }
  return buf;
}

export function binaryName(platform: string): string {
  return platform === "win32" ? "podide.exe" : "podide";
}

async function exists(path: string): Promise<boolean> {
  try {
    return (await stat(path)).isFile();
  } catch {
    return false;
  }
}

/**
 * installCli returns the path of the release's CLI under dir, downloading
 * it first if needed. Each version lives in its own directory: ssh config
 * written by an older version keeps working until it is rewritten.
 */
export async function installCli(
  info: ReleaseInfo,
  dir: string,
  platform: string,
  arch: string,
  fetcher: Fetcher = httpsFetch,
): Promise<string> {
  if (!/^[0-9]+\.[0-9]+\.[0-9]+$/.test(info.version)) {
    throw new Error("this build of the extension has no CLI release; set podide.cliPath");
  }
  const asset = info.assets[`${platform}-${arch}`];
  if (!asset) {
    throw new Error(`no podide CLI for ${platform}-${arch}; install it yourself and set podide.cliPath`);
  }
  const versionDir = join(dir, info.version);
  const bin = join(versionDir, binaryName(platform));
  if (await exists(bin)) {
    return bin;
  }
  const archive = await fetcher(info.baseUrl + asset.file);
  const sum = createHash("sha256").update(archive).digest("hex");
  if (sum !== asset.sha256) {
    throw new Error(`checksum mismatch for ${asset.file}: got ${sum}, want ${asset.sha256}`);
  }
  const data = asset.file.endsWith(".zip")
    ? fromZip(archive, binaryName(platform))
    : fromTarGz(archive, binaryName(platform));
  await mkdir(versionDir, { recursive: true });
  await removeStaleTemps(versionDir);
  // Write next to the target and rename: a concurrent install (a second
  // window) never sees a half-written binary.
  const tmp = `${bin}.${randomBytes(6).toString("hex")}.tmp`;
  try {
    await writeFile(tmp, data, { mode: 0o755 });
    await chmod(tmp, 0o755);
    await rename(tmp, bin);
  } catch (err) {
    await rm(tmp, { force: true });
    if (await exists(bin)) {
      return bin; // another window won the race (Windows cannot rename over it)
    }
    throw err;
  }
  return bin;
}

function parseVersion(v: string): number[] | undefined {
  const m = /^([0-9]+)\.([0-9]+)\.([0-9]+)$/.exec(v);
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : undefined;
}

/** older reports whether version a is lower than b. */
export function older(a: string, b: string): boolean {
  const x = parseVersion(a);
  const y = parseVersion(b);
  if (!x || !y) {
    return false;
  }
  for (let i = 0; i < 3; i++) {
    if ((x[i] ?? 0) !== (y[i] ?? 0)) {
      return (x[i] ?? 0) < (y[i] ?? 0);
    }
  }
  return false;
}

/**
 * removeOlderVersions deletes CLI versions older than current under dir.
 * On Windows a binary still running (an ssh-proxy) cannot be deleted;
 * that version stays until a later start.
 */
export async function removeOlderVersions(dir: string, current: string): Promise<void> {
  let entries: string[];
  try {
    entries = await readdir(dir);
  } catch {
    return;
  }
  for (const e of entries) {
    if (older(e, current)) {
      await rm(join(dir, e), { recursive: true, force: true }).catch(() => undefined);
    }
  }
}

/** removeStaleTemps deletes temp files of installs that died midway. */
async function removeStaleTemps(dir: string): Promise<void> {
  let entries: string[];
  try {
    entries = await readdir(dir);
  } catch {
    return;
  }
  const cutoff = Date.now() - 10 * 60_000;
  for (const e of entries) {
    if (!e.endsWith(".tmp")) {
      continue;
    }
    const p = join(dir, e);
    try {
      if ((await stat(p)).mtimeMs < cutoff) {
        await rm(p, { force: true });
      }
    } catch {
      // gone meanwhile
    }
  }
}
