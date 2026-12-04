import assert from "node:assert/strict";
import { test } from "node:test";
import { CliError, run, runJSON } from "../src/cli.ts";

const node = process.execPath;

test("run returns stdout and streams lines", async () => {
  const lines: string[] = [];
  const out = await run(node, ["-e", 'console.log("a"); console.error("noise"); console.log("b")'], {
    onLine: (l) => lines.push(l),
  });
  assert.equal(out, "a\nb\n");
  assert.deepEqual(lines, ["a", "b"]);
});

test("run reports the exit code and stderr", async () => {
  await assert.rejects(
    run(node, ["-e", 'console.error("podide: no token: run podide login"); process.exit(3)']),
    (err) => {
      assert.ok(err instanceof CliError);
      assert.equal(err.code, 3);
      assert.ok(err.signInNeeded);
      assert.equal(err.message, "no token: run podide login");
      return true;
    },
  );
  await assert.rejects(run(node, ["-e", "process.exit(1)"]), (err) => err instanceof CliError && !err.signInNeeded);
  await assert.rejects(run("/nonexistent/podide", []), (err) => err instanceof CliError && err.code === null);
});

test("run can be cancelled", async () => {
  const controller = new AbortController();
  const p = run(node, ["-e", "setTimeout(() => {}, 60000)"], { signal: controller.signal });
  controller.abort();
  await assert.rejects(p, CliError);
});

test("runJSON", async () => {
  assert.deepEqual(await runJSON(node, ["-e", 'console.log(JSON.stringify([{"name":"dev"}]))']), [{ name: "dev" }]);
  await assert.rejects(runJSON(node, ["-e", 'console.log("Usage: podide")']), /no JSON/);
});
