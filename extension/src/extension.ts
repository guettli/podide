// podide for VS Code: open a workspace pod with Remote-SSH from a link
// (vscode://podide.podide/open?server=…&workspace=…) or the command
// palette. The podide CLI does the work; this extension installs it,
// drives its login and opens the remote window.

import { stat } from "node:fs/promises";
import { hostname } from "node:os";
import * as vscode from "vscode";
import { CliError, run, runJSON } from "./cli.ts";
import releaseInfo from "./cli-release.json" with { type: "json" };
import { installCli, removeOlderVersions } from "./install.ts";
import {
  aliasPrefix,
  type OpenLink,
  parseOpenLink,
  parseServer,
  remoteAuthority,
  sameOrigin,
  validEnvironment,
  validFolder,
  validSSHUser,
  validUserCode,
  validWorkspace,
} from "./names.ts";

interface Workspace {
  name: string;
  environment?: string;
  ready: boolean;
  deleting?: boolean;
  reason?: string;
  sshUser?: string;
  folder?: string;
}

interface Environment {
  name: string;
  description?: string;
  sshUser?: string;
  folder?: string;
}

/** Remote-SSH and its forks (VSCodium, Cursor) that use ssh-remote+ URIs. */
const remoteSSHExtensions = ["ms-vscode-remote.remote-ssh", "jeanp413.open-remote-ssh", "anysphere.remote-ssh"];

/** The gateways the user signed in to or opened a link of. */
const serversKey = "podide.servers";

class Cancelled extends Error {}

let log: vscode.LogOutputChannel;
let context: vscode.ExtensionContext;
let cliPromise: Promise<string> | undefined;

export function activate(ctx: vscode.ExtensionContext): void {
  context = ctx;
  log = vscode.window.createOutputChannel("podide", { log: true });
  ctx.subscriptions.push(
    log,
    vscode.window.registerUriHandler({ handleUri }),
    vscode.commands.registerCommand("podide.open", () => guard(() => openCommand())),
    vscode.commands.registerCommand("podide.createWorkspace", () => guard(() => createCommand())),
    vscode.commands.registerCommand("podide.deleteWorkspace", () => guard(() => deleteCommand())),
    vscode.commands.registerCommand("podide.login", () => guard(() => loginCommand())),
    vscode.commands.registerCommand("podide.showLog", () => log.show()),
    vscode.workspace.onDidChangeConfiguration((e) => {
      if (e.affectsConfiguration("podide.cliPath")) {
        cliPromise = undefined;
      }
    }),
  );
}

export function deactivate(): void {}

/** guard runs a command and reports its error. */
async function guard(f: () => Promise<void>): Promise<void> {
  try {
    await f();
  } catch (err) {
    if (err instanceof Cancelled) {
      return;
    }
    const msg = err instanceof Error ? err.message : String(err);
    log.error(msg);
    const choice = await vscode.window.showErrorMessage(`podide: ${msg}`, "Show Log");
    if (choice === "Show Log") {
      log.show();
    }
  }
}

function handleUri(uri: vscode.Uri): void {
  void guard(async () => {
    if (uri.path !== "/open") {
      throw new Error(`unknown link ${uri.path}; expected /open`);
    }
    const link = parseOpenLink(uri.query);
    await trustServer(link.server);
    await openFlow(link);
  });
}

// ---- servers --------------------------------------------------------------

function knownServers(): string[] {
  const list = context.globalState.get<unknown>(serversKey);
  if (!Array.isArray(list)) {
    return [];
  }
  return list.filter((s): s is string => {
    try {
      return typeof s === "string" && parseServer(s) === s;
    } catch {
      return false;
    }
  });
}

async function rememberServer(server: string): Promise<void> {
  const list = knownServers().filter((s) => s !== server);
  await context.globalState.update(serversKey, [server, ...list]);
}

/**
 * trustServer asks before using a gateway first seen in a link: the
 * gateway runs the login and decides what ssh connects to.
 */
async function trustServer(server: string): Promise<void> {
  if (knownServers().includes(server)) {
    return;
  }
  const choice = await vscode.window.showWarningMessage(
    `Connect to the podide gateway ${server}?`,
    {
      modal: true,
      detail:
        "A link asks to open a workspace on this gateway. Continue only if you trust it: " +
        "you will sign in there, and VS Code will connect to the workspace it provides.",
    },
    "Connect",
  );
  if (choice !== "Connect") {
    throw new Cancelled();
  }
  await rememberServer(server);
}

async function pickServer(): Promise<string> {
  const servers = knownServers();
  const other = "$(add) Other gateway…";
  let server: string | undefined;
  if (servers.length > 0) {
    const picked = await vscode.window.showQuickPick([...servers, other], { title: "podide gateway" });
    if (picked === undefined) {
      throw new Cancelled();
    }
    server = picked === other ? undefined : picked;
  }
  if (server === undefined) {
    const input = await vscode.window.showInputBox({
      title: "podide gateway URL",
      placeHolder: "https://podide.example.com",
      ignoreFocusOut: true,
      validateInput: (v) => {
        try {
          parseServer(v);
          return undefined;
        } catch (err) {
          return err instanceof Error ? err.message : String(err);
        }
      },
    });
    if (input === undefined) {
      throw new Cancelled();
    }
    server = parseServer(input);
  }
  await rememberServer(server);
  return server;
}

// ---- CLI ------------------------------------------------------------------

function cli(): Promise<string> {
  if (!cliPromise) {
    const p = resolveCli();
    cliPromise = p;
    p.catch(() => {
      if (cliPromise === p) {
        cliPromise = undefined;
      }
    });
  }
  return cliPromise;
}

/**
 * cliChecked is cli(), but resolves again when the binary is gone: a
 * window of a newer extension version may have removed this one's CLI.
 */
async function cliChecked(): Promise<string> {
  const bin = await cli();
  try {
    await stat(bin);
    return bin;
  } catch {
    log.warn(`${bin} is gone; resolving the CLI again`);
    cliPromise = undefined;
    return cli();
  }
}

async function resolveCli(): Promise<string> {
  const configured = vscode.workspace.getConfiguration("podide").get<string>("cliPath", "").trim();
  if (configured) {
    return configured;
  }
  const dir = vscode.Uri.joinPath(context.globalStorageUri, "cli").fsPath;
  const bin = await vscode.window.withProgress(
    { location: vscode.ProgressLocation.Notification, title: `podide: installing the CLI ${releaseInfo.version}…` },
    () => installCli(releaseInfo, dir, process.platform, process.arch),
  );
  log.info(`CLI ${releaseInfo.version}: ${bin}`);
  // Older versions are only referenced by ssh config that config-ssh
  // rewrites for every known gateway first.
  // Point the ssh config of every known gateway at this CLI before anything
  // else writes it, and remove older versions only when that worked: ssh
  // config may still name them otherwise. Newer versions are kept, they
  // belong to a window that already updated the extension.
  if (await refreshSSHConfigs(bin)) {
    await removeOlderVersions(dir, releaseInfo.version);
  }
  return bin;
}

/** refreshSSHConfigs points every known gateway's ssh config at bin. */
async function refreshSSHConfigs(bin: string): Promise<boolean> {
  let ok = true;
  for (const server of knownServers()) {
    try {
      await run(bin, ["config-ssh", "--server", server, "--alias-prefix", aliasPrefix(server)], { log: logLine });
    } catch (err) {
      ok = false;
      log.warn(`config-ssh for ${server}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  return ok;
}

function logLine(line: string): void {
  log.info(line);
}

/**
 * withSignIn runs f, and when the CLI says a login is needed (no token,
 * or the gateway rejected it), signs in and runs f once more.
 */
async function withSignIn<T>(server: string, f: (bin: string) => Promise<T>): Promise<T> {
  const bin = await cliChecked();
  try {
    return await f(bin);
  } catch (err) {
    if (!(err instanceof CliError) || !err.signInNeeded) {
      throw err;
    }
  }
  await login(server);
  return f(bin);
}

async function login(server: string): Promise<void> {
  const bin = await cliChecked();
  const controller = new AbortController();
  let opened = false;
  let failure: string | undefined;
  await vscode.window.withProgress(
    { location: vscode.ProgressLocation.Notification, title: `podide: sign in to ${server}`, cancellable: true },
    async (progress, token) => {
      token.onCancellationRequested(() => controller.abort());
      const args = ["login", "--json", "--server", server, "--alias-prefix", aliasPrefix(server)];
      args.push("--client", `${vscode.env.appName} on ${hostname()}`);
      try {
        await run(bin, args, {
          signal: controller.signal,
          log: logLine,
          onLine: (line) => {
            let msg: { verificationUrl?: unknown; userCode?: unknown };
            try {
              msg = JSON.parse(line);
            } catch {
              return;
            }
            const { verificationUrl: url, userCode: code } = msg;
            if (opened || typeof url !== "string" || typeof code !== "string") {
              return;
            }
            if (!sameOrigin(server, url) || !validUserCode(code)) {
              failure = `the gateway sent a login URL outside ${server} or an invalid code; not opening it`;
              controller.abort();
              return;
            }
            opened = true;
            progress.report({ message: `approve code ${code} in your browser` });
            void vscode.env.openExternal(vscode.Uri.parse(url));
            void vscode.window
              .showInformationMessage(
                `podide: in the browser, check that the code is ${code} and approve.`,
                "Open Browser Again",
                "Copy Code",
              )
              .then((choice) => {
                if (choice === "Open Browser Again") {
                  void vscode.env.openExternal(vscode.Uri.parse(url));
                } else if (choice === "Copy Code") {
                  void vscode.env.clipboard.writeText(code);
                }
              });
          },
        });
      } catch (err) {
        if (failure) {
          throw new Error(failure);
        }
        if (token.isCancellationRequested) {
          throw new Cancelled();
        }
        throw err;
      }
    },
  );
  await rememberServer(server);
  log.info(`signed in to ${server}`);
}

// ---- workspaces -----------------------------------------------------------

function cleanWorkspaces(list: unknown): Workspace[] {
  if (!Array.isArray(list)) {
    throw new Error("the CLI returned no workspace list");
  }
  return list.filter((w): w is Workspace => typeof w?.name === "string" && validWorkspace(w.name));
}

async function listWorkspaces(server: string): Promise<Workspace[]> {
  const list = await withSignIn(server, (bin) =>
    runJSON<unknown>(bin, ["workspace", "list", "--json", "--server", server], { log: logLine }),
  );
  return cleanWorkspaces(list);
}

async function listEnvironments(server: string): Promise<Environment[]> {
  const list = await withSignIn(server, (bin) =>
    runJSON<unknown>(bin, ["environments", "--json", "--server", server], { log: logLine }),
  );
  if (!Array.isArray(list)) {
    throw new Error("the CLI returned no environment list");
  }
  return list.filter((e): e is Environment => typeof e?.name === "string" && validEnvironment(e.name));
}

async function pickEnvironment(server: string, preset?: string): Promise<string> {
  if (preset) {
    return preset;
  }
  const envs = await listEnvironments(server);
  if (envs.length === 0) {
    throw new Error(`${server} offers no environments`);
  }
  if (envs.length === 1 && envs[0]) {
    return envs[0].name;
  }
  const picked = await vscode.window.showQuickPick(
    envs.map((e) => ({ label: e.name, detail: e.description ?? "" })),
    { title: "Environment for the new workspace" },
  );
  if (!picked) {
    throw new Cancelled();
  }
  return picked.label;
}

async function createWorkspace(server: string, name: string | undefined, environment?: string): Promise<Workspace> {
  const env = await pickEnvironment(server, environment);
  const args = ["workspace", "create"];
  if (name) {
    args.push(name);
  }
  args.push("--environment", env, "--json", "--server", server);
  const created = await withSignIn(server, (bin) => runJSON<unknown>(bin, args, { log: logLine }));
  const [w] = cleanWorkspaces([created]);
  if (!w) {
    throw new Error("the gateway returned an invalid workspace");
  }
  log.info(`created workspace ${w.name} from ${env}`);
  return w;
}

async function askName(): Promise<string | undefined> {
  const name = await vscode.window.showInputBox({
    title: "Name of the new workspace",
    placeHolder: "empty: the gateway picks one",
    validateInput: (v) =>
      v === "" || validWorkspace(v)
        ? undefined
        : "1-40 lowercase letters, digits and single dashes; starts with a letter, ends with a letter or digit",
  });
  if (name === undefined) {
    throw new Cancelled();
  }
  return name || undefined;
}

function describe(w: Workspace): string {
  if (w.deleting) {
    return "deleting";
  }
  return w.ready ? "ready" : `starting${w.reason ? `: ${w.reason}` : ""}`;
}

// ---- opening --------------------------------------------------------------

async function ensureRemoteSSH(): Promise<void> {
  if (remoteSSHExtensions.some((id) => vscode.extensions.getExtension(id))) {
    return;
  }
  // VS Code's Remote-SSH is on the Microsoft Marketplace only; Open VSX
  // builds (VSCodium and others) use Open Remote - SSH.
  const id =
    vscode.env.uriScheme === "vscode" || vscode.env.uriScheme === "vscode-insiders"
      ? "ms-vscode-remote.remote-ssh"
      : "jeanp413.open-remote-ssh";
  const choice = await vscode.window.showInformationMessage(
    "podide opens workspaces with a Remote-SSH extension, which is not installed.",
    { modal: true },
    `Install ${id}`,
  );
  if (!choice) {
    throw new Cancelled();
  }
  await vscode.commands.executeCommand("workbench.extensions.installExtension", id);
}

function warnAboutSSHConfigSetting(): void {
  const configFile = vscode.workspace.getConfiguration("remote.SSH").get<string>("configFile", "");
  if (configFile) {
    log.warn(
      `remote.SSH.configFile is ${configFile}; podide writes its hosts to ~/.ssh/config (via Include podide/config). ` +
        "If Remote-SSH does not find the workspace host, add 'Include podide/config' to that file.",
    );
  }
}

async function sshUser(w: Workspace): Promise<string> {
  if (w.sshUser && validSSHUser(w.sshUser)) {
    return w.sshUser;
  }
  const user = await vscode.window.showInputBox({
    title: `Login user of workspace ${w.name}`,
    prompt: "The environment does not say which user its image logs in as.",
    value: "vscode",
    validateInput: (v) => (validSSHUser(v) ? undefined : "a Unix user name such as vscode"),
  });
  if (!user) {
    throw new Cancelled();
  }
  return user;
}

async function openWorkspace(server: string, w: Workspace): Promise<void> {
  const prefix = aliasPrefix(server);
  // Keeps the ssh config pointing at this CLI, wherever it lives now.
  await withSignIn(server, (bin) =>
    run(bin, ["config-ssh", "--server", server, "--alias-prefix", prefix], { log: logLine }),
  );
  warnAboutSSHConfigSetting();
  const authority = remoteAuthority(prefix, w.name, await sshUser(w));
  const forceNewWindow = vscode.workspace.workspaceFolders !== undefined || vscode.env.remoteName !== undefined;
  log.info(`opening ${authority}${w.folder ?? ""}`);
  if (w.folder && validFolder(w.folder)) {
    const uri = vscode.Uri.from({ scheme: "vscode-remote", authority, path: w.folder });
    await vscode.commands.executeCommand("vscode.openFolder", uri, { forceNewWindow });
  } else {
    await vscode.commands.executeCommand("vscode.newWindow", {
      remoteAuthority: authority,
      reuseWindow: !forceNewWindow,
    });
  }
}

async function openFlow(link: OpenLink): Promise<void> {
  const { server } = link;
  await ensureRemoteSSH();
  const list = await listWorkspaces(server);
  let w: Workspace | undefined;
  if (link.workspace) {
    w = list.find((x) => x.name === link.workspace);
    if (!w) {
      const choice = await vscode.window.showInformationMessage(
        `You have no workspace ${link.workspace} on ${server}. Create it?`,
        {
          modal: true,
          detail: link.environment
            ? `The link asks for environment ${link.environment}.`
            : "You will pick its environment next.",
        },
        "Create",
      );
      if (choice !== "Create") {
        throw new Cancelled();
      }
      w = await createWorkspace(server, link.workspace, link.environment);
    }
  } else {
    w = await pickWorkspace(server, list, true, link.environment);
  }
  await openWorkspace(server, w);
}

async function pickWorkspace(
  server: string,
  list: Workspace[],
  offerCreate: boolean,
  environment?: string,
): Promise<Workspace> {
  type Item = vscode.QuickPickItem & { workspace?: Workspace };
  const items: Item[] = list.map((w) => ({
    label: w.name,
    description: w.environment ?? "",
    detail: describe(w),
    workspace: w,
  }));
  if (offerCreate) {
    items.push({ label: "$(add) Create a new workspace…" });
  }
  if (items.length === 0) {
    throw new Error(`you have no workspaces on ${server}`);
  }
  const picked = await vscode.window.showQuickPick(items, { title: `Workspaces on ${server}` });
  if (!picked) {
    throw new Cancelled();
  }
  return picked.workspace ?? createWorkspace(server, await askName(), environment);
}

// ---- commands -------------------------------------------------------------

async function openCommand(): Promise<void> {
  await openFlow({ server: await pickServer() });
}

async function createCommand(): Promise<void> {
  const server = await pickServer();
  await ensureRemoteSSH();
  const w = await createWorkspace(server, await askName());
  const choice = await vscode.window.showInformationMessage(`Workspace ${w.name} is starting.`, "Open");
  if (choice === "Open") {
    await openWorkspace(server, w);
  }
}

async function deleteCommand(): Promise<void> {
  const server = await pickServer();
  const w = await pickWorkspace(
    server,
    (await listWorkspaces(server)).filter((x) => !x.deleting),
    false,
  );
  const choice = await vscode.window.showWarningMessage(
    `Delete workspace ${w.name} on ${server}?`,
    { modal: true, detail: "Its pod and volumes are deleted, with all files that are not pushed elsewhere." },
    "Delete",
  );
  if (choice !== "Delete") {
    throw new Cancelled();
  }
  await withSignIn(server, (bin) =>
    run(bin, ["workspace", "delete", w.name, "--yes", "--server", server, "--alias-prefix", aliasPrefix(server)], {
      log: logLine,
    }),
  );
  void vscode.window.showInformationMessage(`Deleting workspace ${w.name}.`);
}

async function loginCommand(): Promise<void> {
  await login(await pickServer());
  void vscode.window.showInformationMessage("podide: signed in.");
}
