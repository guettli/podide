// Runs the podide CLI. Every gateway call goes through it, so the token,
// ssh config and certificates are handled in one place (the Go client).

import { spawn } from "node:child_process";
import { createInterface } from "node:readline";

/** exitSignIn: the CLI's exit code when `podide login` is needed. */
export const exitSignIn = 3;

export class CliError extends Error {
  readonly code: number | null;
  constructor(message: string, code: number | null) {
    super(message);
    this.code = code;
  }
  get signInNeeded(): boolean {
    return this.code === exitSignIn;
  }
}

export interface RunOptions {
  signal?: AbortSignal;
  /** onLine gets each stdout line as it arrives. */
  onLine?: (line: string) => void;
  log?: (line: string) => void;
  timeoutMs?: number;
}

const maxOutput = 4 << 20;

/** run runs bin with args and resolves with stdout; it rejects with CliError. */
export function run(bin: string, args: string[], opts: RunOptions = {}): Promise<string> {
  opts.log?.(`$ podide ${args.join(" ")}`);
  return new Promise((resolve, reject) => {
    const child = spawn(bin, args, {
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
      ...(opts.signal ? { signal: opts.signal } : {}),
      ...(opts.timeoutMs ? { timeout: opts.timeoutMs } : {}),
    });
    let stdout = "";
    let stderr = "";
    const lines = createInterface({ input: child.stdout });
    lines.on("line", (line) => {
      if (stdout.length < maxOutput) {
        stdout += `${line}\n`;
      }
      opts.onLine?.(line);
    });
    child.stderr.setEncoding("utf8");
    child.stderr.on("data", (chunk: string) => {
      if (stderr.length < maxOutput) {
        stderr += chunk;
      }
      for (const l of chunk.split("\n")) {
        if (l.trim()) {
          opts.log?.(`  ${l}`);
        }
      }
    });
    child.on("error", (err) => {
      reject(new CliError(`podide: ${err.message}`, null));
    });
    child.on("close", (code) => {
      lines.close();
      if (code === 0) {
        resolve(stdout);
        return;
      }
      const msg = stderr.trim().replace(/^podide:\s*/m, "") || `podide exited with ${code}`;
      reject(new CliError(msg, code));
    });
  });
}

/** runJSON runs a --json command and parses its output. */
export async function runJSON<T>(bin: string, args: string[], opts: RunOptions = {}): Promise<T> {
  const out = await run(bin, args, opts);
  try {
    return JSON.parse(out) as T;
  } catch {
    throw new CliError(`podide ${args[0] ?? ""} printed no JSON; is podide.cliPath an older CLI?`, null);
  }
}
