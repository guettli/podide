import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fromTarGz, fromZip } from "../src/archive.ts";
import { installCli, type ReleaseInfo, removeOtherVersions } from "../src/install.ts";

const binary = Buffer.from(`#!/bin/sh\necho podide ${"x".repeat(3000)}\n`);

/** archives builds a tar.gz and zips (deflated and stored) like GoReleaser's. */
async function archives(): Promise<{ dir: string; tgz: Buffer; zip: Buffer; stored: Buffer }> {
  const dir = await mkdtemp(join(tmpdir(), "podide-ext-test-"));
  const src = join(dir, "src");
  await mkdir(src);
  await writeFile(join(src, "LICENSE"), "license\n");
  await writeFile(join(src, "podide"), binary, { mode: 0o755 });
  await writeFile(join(src, "podide.exe"), binary);
  execFileSync("tar", ["-czf", join(dir, "a.tar.gz"), "-C", src, "LICENSE", "podide"]);
  const py = `
import sys, zipfile
for name, method in ((sys.argv[1], zipfile.ZIP_DEFLATED), (sys.argv[2], zipfile.ZIP_STORED)):
    with zipfile.ZipFile(name, "w", method) as z:
        z.write(sys.argv[3] + "/LICENSE", "LICENSE")
        z.write(sys.argv[3] + "/podide.exe", "podide.exe")
`;
  execFileSync("python3", ["-I", "-c", py, join(dir, "a.zip"), join(dir, "s.zip"), src]);
  return {
    dir,
    tgz: await readFile(join(dir, "a.tar.gz")),
    zip: await readFile(join(dir, "a.zip")),
    stored: await readFile(join(dir, "s.zip")),
  };
}

test("archives", async () => {
  const a = await archives();
  assert.deepEqual(fromTarGz(a.tgz, "podide"), binary);
  assert.deepEqual(fromZip(a.zip, "podide.exe"), binary);
  assert.deepEqual(fromZip(a.stored, "podide.exe"), binary);
  assert.throws(() => fromTarGz(a.tgz, "missing"), /not found/);
  assert.throws(() => fromZip(a.zip, "podide"), /not found/);
  assert.throws(() => fromZip(Buffer.from("not a zip at all, really not a zip"), "podide"), /not a zip/);
  assert.throws(() => fromTarGz(Buffer.from("junk"), "podide"));
});

function sha256(b: Buffer): string {
  return createHash("sha256").update(b).digest("hex");
}

test("installCli verifies and installs", async () => {
  const a = await archives();
  const info: ReleaseInfo = {
    version: "1.2.3",
    baseUrl: "https://example.invalid/v1.2.3/",
    assets: {
      "linux-x64": { file: "podide_linux_amd64.tar.gz", sha256: sha256(a.tgz) },
      "win32-x64": { file: "podide_windows_amd64.zip", sha256: sha256(a.zip) },
      "darwin-arm64": { file: "podide_darwin_arm64.tar.gz", sha256: "0".repeat(64) },
    },
  };
  const fetched: string[] = [];
  const fetcher = async (url: string) => {
    fetched.push(url);
    return url.endsWith(".zip") ? a.zip : a.tgz;
  };
  const dir = join(a.dir, "cli");

  const bin = await installCli(info, dir, "linux", "x64", fetcher);
  assert.equal(bin, join(dir, "1.2.3", "podide"));
  assert.deepEqual(await readFile(bin), binary);
  assert.equal((await stat(bin)).mode & 0o777, 0o755);
  assert.deepEqual(fetched, ["https://example.invalid/v1.2.3/podide_linux_amd64.tar.gz"]);
  // Installed: no second download.
  assert.equal(await installCli(info, dir, "linux", "x64", fetcher), bin);
  assert.equal(fetched.length, 1);

  const exe = await installCli(info, join(a.dir, "win"), "win32", "x64", fetcher);
  assert.deepEqual(await readFile(exe), binary);

  await assert.rejects(installCli(info, join(a.dir, "mac"), "darwin", "arm64", fetcher), /checksum mismatch/);
  await assert.rejects(stat(join(a.dir, "mac", "1.2.3", "podide")));
  await assert.rejects(installCli(info, dir, "freebsd", "x64", fetcher), /no podide CLI for freebsd-x64/);
  await assert.rejects(installCli({ ...info, version: "" }, dir, "linux", "x64", fetcher), /cliPath/);

  await mkdir(join(dir, "1.0.0"));
  await mkdir(join(dir, "keepme"));
  await removeOtherVersions(dir, "1.2.3");
  await assert.rejects(stat(join(dir, "1.0.0")));
  await stat(join(dir, "keepme"));
  await stat(bin);
});
