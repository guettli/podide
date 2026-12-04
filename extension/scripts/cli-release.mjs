// Writes src/cli-release.json for a release: the CLI version this
// extension downloads and the SHA-256 of each archive, from GoReleaser's
// checksums.txt. The extension checks the download against these.
//
//   node scripts/cli-release.mjs <version> <checksums.txt>
import { readFileSync, writeFileSync } from "node:fs";

const [version, checksums] = process.argv.slice(2);
if (!/^[0-9]+\.[0-9]+\.[0-9]+$/.test(version ?? "") || !checksums) {
  console.error("usage: cli-release.mjs <x.y.z> <checksums.txt>");
  process.exit(2);
}
const platforms = {
  "linux-x64": "podide_linux_amd64.tar.gz",
  "linux-arm64": "podide_linux_arm64.tar.gz",
  "darwin-x64": "podide_darwin_amd64.tar.gz",
  "darwin-arm64": "podide_darwin_arm64.tar.gz",
  "win32-x64": "podide_windows_amd64.zip",
  "win32-arm64": "podide_windows_arm64.zip",
};
const sums = new Map();
for (const line of readFileSync(checksums, "utf8").split("\n")) {
  const m = /^([0-9a-f]{64})\s+\*?(\S+)$/.exec(line.trim());
  if (m) {
    sums.set(m[2], m[1]);
  }
}
const assets = {};
for (const [platform, file] of Object.entries(platforms)) {
  const sha256 = sums.get(file);
  if (!sha256) {
    console.error(`${file} is not in ${checksums}`);
    process.exit(1);
  }
  assets[platform] = { file, sha256 };
}
const out = {
  version,
  baseUrl: `https://github.com/guettli/podide/releases/download/v${version}/`,
  assets,
};
writeFileSync(new URL("../src/cli-release.json", import.meta.url), `${JSON.stringify(out, null, 2)}\n`);
