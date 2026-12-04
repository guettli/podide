import assert from "node:assert/strict";
import { test } from "node:test";
import {
  aliasPrefix,
  parseOpenLink,
  parseServer,
  remoteAuthority,
  sameOrigin,
  validFolder,
  validWorkspace,
} from "../src/names.ts";

test("parseServer canonicalises", () => {
  assert.equal(parseServer("https://Podide.Example.com:443/"), "https://podide.example.com");
  assert.equal(parseServer(" https://podide.example.com:8443/gw "), "https://podide.example.com:8443/gw");
  assert.equal(parseServer("http://127.0.0.1:8080"), "http://127.0.0.1:8080");
  assert.equal(parseServer("http://localhost:8080"), "http://localhost:8080");
});

test("parseServer rejects", () => {
  for (const bad of [
    "",
    "podide.example.com",
    "ftp://podide.example.com",
    "http://podide.example.com",
    "https://u:p@podide.example.com",
    "https://podide.example.com/?x=1",
    "https://podide.example.com/#x",
    "https://podide.example.com/a%20b",
    "https://podide.example.com/$(id)",
    "https://podide_example.com",
    "javascript:alert(1)",
  ]) {
    assert.throws(() => parseServer(bad), Error, bad);
  }
});

test("aliasPrefix", () => {
  assert.equal(aliasPrefix("https://podide.example.com"), "podide.example.com");
  assert.equal(aliasPrefix("https://podide.example.com:8443"), "podide.example.com-8443");
  assert.equal(aliasPrefix("http://localhost:8080"), "localhost-8080");
  for (const s of ["https://xn--bcher-kva.example", "https://podide.example.com/gw", "http://[::1]:8080"]) {
    assert.match(aliasPrefix(s), /^podide-[0-9a-f]{12}$/, s);
  }
  assert.notEqual(aliasPrefix("https://a.example/x"), aliasPrefix("https://a.example/y"));
  // The same vectors as TestAliasPrefix in internal/client: the CLI and the
  // gateway page must derive the same prefix.
  assert.equal(aliasPrefix("https://podide.example.com/gw"), "podide-80d949a20630");
  assert.equal(aliasPrefix("https://xn--bcher-kva.example"), "podide-edcf346bca2d");
  assert.equal(aliasPrefix("http://[::1]:8080"), "podide-23f440d84221");
  assert.equal(aliasPrefix("https://podide.example.com:8443/gw"), "podide-ecc5a5b98504");
});

test("sameOrigin", () => {
  assert.ok(sameOrigin("https://podide.example.com", "https://podide.example.com/cli-login"));
  assert.ok(sameOrigin("https://podide.example.com", "https://PODIDE.example.com:443/cli-login"));
  assert.ok(!sameOrigin("https://podide.example.com", "https://evil.example/cli-login"));
  assert.ok(!sameOrigin("https://podide.example.com", "https://podide.example.com@evil.example/"));
  assert.ok(!sameOrigin("https://podide.example.com", "https://x@podide.example.com/"));
  assert.ok(!sameOrigin("https://podide.example.com", "http://podide.example.com/"));
  assert.ok(!sameOrigin("https://podide.example.com", "not a url"));
});

test("parseOpenLink", () => {
  assert.deepEqual(parseOpenLink("server=https%3A%2F%2Fpodide.example.com%2F&workspace=dev&environment=debian&x=y"), {
    server: "https://podide.example.com",
    workspace: "dev",
    environment: "debian",
  });
  assert.deepEqual(parseOpenLink("server=https://podide.example.com&workspace="), {
    server: "https://podide.example.com",
  });
  assert.throws(() => parseOpenLink("workspace=dev"));
  assert.throws(() => parseOpenLink("server=https://podide.example.com&workspace=a--b"));
  assert.throws(() => parseOpenLink("server=https://podide.example.com&workspace=Dev"));
  assert.throws(() => parseOpenLink("server=https://podide.example.com&environment=a%20b"));
  assert.throws(() => parseOpenLink("server=http://podide.example.com"));
});

test("names", () => {
  assert.ok(validWorkspace("dev-1"));
  assert.ok(!validWorkspace("1dev"));
  assert.ok(!validWorkspace(`a${"b".repeat(40)}`));
  assert.ok(validFolder("/workspaces"));
  assert.ok(!validFolder("/workspaces/../etc"));
  assert.ok(!validFolder("/a b"));
});

test("remoteAuthority", () => {
  assert.equal(remoteAuthority("podide.example.com", "dev", "vscode"), "ssh-remote+vscode@podide.example.com--dev");
  assert.throws(() => remoteAuthority("podide.example.com", "dev", "root@x"));
  assert.throws(() => remoteAuthority("a--b", "dev", "vscode"));
  assert.throws(() => remoteAuthority("podide", "Dev", "vscode"));
});
