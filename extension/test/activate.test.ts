// Loads the built bundle with a fake vscode module: catches bundling and
// activation errors and checks the manifest against the code.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import Module, { createRequire } from "node:module";
import { test } from "node:test";

const require = createRequire(import.meta.url);

type Fn = (...args: unknown[]) => unknown;

function fakeVSCode() {
  const calls: {
    warnings: unknown[][];
    errors: unknown[][];
    commands: Map<string, Fn>;
    uriHandler?: { handleUri: Fn };
  } = {
    warnings: [],
    errors: [],
    commands: new Map(),
  };
  const disposable = { dispose() {} };
  const vscode = {
    window: {
      createOutputChannel: () => ({ ...disposable, info() {}, warn() {}, error() {}, show() {} }),
      registerUriHandler: (h: { handleUri: Fn }) => {
        calls.uriHandler = h;
        return disposable;
      },
      showWarningMessage: async (...args: unknown[]) => {
        calls.warnings.push(args);
        return undefined; // the user closes the dialog
      },
      showErrorMessage: async (...args: unknown[]) => {
        calls.errors.push(args);
        return undefined;
      },
    },
    commands: {
      registerCommand: (id: string, f: Fn) => {
        calls.commands.set(id, f);
        return disposable;
      },
    },
    workspace: { onDidChangeConfiguration: () => disposable },
    ProgressLocation: { Notification: 15 },
  };
  return { vscode, calls };
}

test("activate registers the manifest's commands and the link handler", async () => {
  const { vscode, calls } = fakeVSCode();
  const m = Module as unknown as { _resolveFilename: Fn };
  const resolve = m._resolveFilename;
  m._resolveFilename = function (this: unknown, request: unknown, ...rest: unknown[]) {
    return request === "vscode" ? "vscode" : resolve.call(this, request, ...rest);
  };
  require.cache.vscode = {
    id: "vscode",
    filename: "vscode",
    loaded: true,
    exports: vscode,
  } as unknown as NodeJS.Module;
  try {
    const ext = require("../dist/extension.cjs");
    const state = new Map<string, unknown>();
    ext.activate({
      subscriptions: [],
      globalState: { get: (k: string) => state.get(k), update: async (k: string, v: unknown) => state.set(k, v) },
      globalStorageUri: { fsPath: "/nonexistent" },
    });

    const manifest = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
    const declared = manifest.contributes.commands.map((c: { command: string }) => c.command).sort();
    assert.deepEqual([...calls.commands.keys()].sort(), declared);
    assert.ok(calls.uriHandler);

    // A bad link is reported, not acted on.
    calls.uriHandler.handleUri({ path: "/open", query: "server=http://evil.example" });
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(calls.errors.length, 1);
    assert.match(String(calls.errors[0]?.[0]), /use https/);

    // A link to a new gateway asks first; closing the dialog stops it.
    calls.uriHandler.handleUri({ path: "/open", query: "server=https://podide.example.com&workspace=dev" });
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(calls.warnings.length, 1);
    assert.match(String(calls.warnings[0]?.[0]), /podide\.example\.com/);
    assert.equal(calls.errors.length, 1);
    assert.equal(state.get("podide.servers"), undefined);
  } finally {
    m._resolveFilename = resolve;
    delete require.cache.vscode;
  }
});
