// agent-files tool: what in a repo's agent config runs code on your machine or widens what an agent may do.
//
// It reads instruction files (CLAUDE.md, AGENTS.md), .claude/settings*.json, .claude/hooks/, .vscode/ and MCP
// and hook configs of other agents. The repo is treated as untrusted: nothing in it is run, no comment or
// setting in it can silence a finding, and a file that cannot be read or parsed is itself a finding.
// JSON is parsed (comments and trailing commas allowed) and rules see decoded strings, so an escaped
// "curl" is still found. Everything is warn tier: the baseline is how a repo accepts its own.
import { readdirSync, readFileSync, realpathSync, statSync, lstatSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { git, mkHit, type Hit } from "./engine";

const INSTRUCTIONS = /(^|\/)(claude(\.local)?|agents(\.override)?)\.md$/i;
const HOOK_FILES = /(^|\/)\.claude\/hooks\/./i;
const CONFIG = /(^|\/)(\.claude\/settings[^/]*\.json|\.vscode\/[^/]+\.json|\.cursor\/hooks\.json|\.codex\/(config\.toml|hooks\.json)|\.gemini\/settings\.json|\.?mcp\.json)$/i;
const AGENT_DIR = /(^|\/)\.(claude(\/hooks)?|vscode|cursor|codex|gemini)$/i; // git lists one of these only when it is a link or submodule
const isAgentFile = (f: string) => INSTRUCTIONS.test(f) || HOOK_FILES.test(f) || CONFIG.test(f);
const MAX_BYTES = 1 << 20;
const MAX_TOML_BYTES = 1 << 16; // finding a TOML key's line is quadratic
const MAX_LITERAL = 120;
const MAX_PER_LINE = 20;

export const WHY = {
  "A0-unreadable": "the check could not read this, so read it yourself",
  "A1-fetch-run": "downloads or decodes code and runs it without anyone reading it",
  "A2-remote-package": "downloads a package and runs it",
  "A3-hook": "runs on your machine by itself, without asking",
  "A4-permission": "lets an agent act without asking you",
  "A5-mcp-server": "a server the agent starts or connects to",
} as const;
type Rule = keyof typeof WHY;
type Add = (rule: Rule, line: number, literal: string, full?: string) => void;

/** Repo text made safe to print: one line, no control or invisible characters, credentials cut, bounded length. */
export function clean(s: string): string {
  const one = s.slice(0, 20 * MAX_LITERAL).replace(/[\p{Cc}\p{Cf}\s]+/gu, " ").trim()
    .replace(/\/\/[^\s/@]*@/g, "//")
    .replace(/([?&][\w.-]+=)[^\s&"']+/g, "$1***")
    .replace(/((?:-[\w-]*(?:key|token|secret|password)[\w-]*[=\s]|\b\w*(?:key|token|secret|password)=|\bbearer\s)["']?)(?!\$)[^\s"']+/gi, "$1***");
  return one.length > MAX_LITERAL || s.length > 20 * MAX_LITERAL ? `${one.slice(0, MAX_LITERAL)}...` : one;
}

// ── Commands ──────────────────────────────────────────────────────────────────────────────────────
// The text is hostile input, so matching stays linear: a pattern is a pair, the second searched for after the
// first, never one regex with an open gap between them. Repeats inside a pattern are bounded.
type Pair = [RegExp, RegExp?];
const SHELL = String.raw`(?:ba|z|da|k|fi|a)?sh`;
const LANG = String.raw`(?:python[\d.]{0,8}|node|bun|deno|perl|ruby|php)`;
const PRE = String.raw`(?:(?:sudo|env|exec|nohup|command|\/usr\/bin\/env)\s+(?:-\S{1,80}\s+|\w{1,80}=\S{0,80}\s+){0,4}){0,3}(?:\/(?:[\w.-]{1,80}\/){1,6})?`;
const SUBSHELL = new RegExp(String.raw`(?:\b(?:${SHELL}|${LANG})(?:\s+-\w{1,20}){0,3}|\beval|\bsource|(?:^|[\s;&|])\.)\s+["']?(?:<\(|\$\(|\x60)`, "i");
// An interpreter given its own code (`| python -m json.tool`, `| node -e ...`) reads the pipe as data.
const PIPED = new RegExp(String.raw`\|\s*${PRE}(?:${SHELL}(?!\s+-c\b)(?=$|[\s"'\x60;&|)<>])|${LANG}(?=\s*(?:$|-\s|-$|["'\x60;&|)<>]))|iex\b|invoke-expression\b)`, "gi");
const THEN_RUN = new RegExp(String.raw`(?:&&|;)\s*(?:${PRE}${SHELL}\s+[^\s-]|(?:sudo\s+)?chmod\s+(?:[ugoa]{0,4}\+\w{0,4}x|[0-7]{0,3}7[0-7]{0,3}\s)|\.\/)`, "gi");
const FETCH = String.raw`\b(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b`;
const DECODE = String.raw`\b(?:base(?:64|32)\s+(?:-\w{0,8}d\w{0,8}|--decode)\b|openssl\s+(?:base64|enc)\s[^|]{0,200}?-d\b|xxd\s+-r\b)`;
/** The ways a source's output gets run: piped to an interpreter, substituted into one, or saved and then run. */
const runs = (source: string): Pair[] => [[new RegExp(source, "i"), PIPED], [SUBSHELL, new RegExp(source, "gi")], [new RegExp(source, "i"), THEN_RUN]];
const FETCH_RUN: Pair[] = [
  ...runs(FETCH),
  ...runs(DECODE),
  [/\b(?:eval|exec|Function)\s*\(/, /\batob\s*\(|b64decode|["']base64["']/g],
  [/\biex\b[\s("'&$]{0,8}(?:iwr|irm|invoke-webrequest|invoke-restmethod|new-object)\b/i],
  [/\b(?:pwsh|powershell)(?:\.exe)?\s.{0,200}?-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{16}/i],
  [/\bdeno\s+run\s.{0,200}?https?:\/\//i],
];
function matchPair(text: string, [first, then]: Pair): string | undefined {
  const a = first.exec(text);
  if (!a || !then) return a?.[0];
  then.lastIndex = a.index + a[0].length;
  return then.exec(text) ? text.slice(a.index, then.lastIndex) : undefined;
}
// Prose words after "npx", so "npx is banned" is not read as running a package called "is".
const PROSE = String.raw`(?:and|or|is|are|was|not|never|instead|for|to|in|on|the|a|an|with|when|if|as|it|from|via|here|commands?|calls?|packages?|equivalents?)(?![\w./@-])`;
const REMOTE_PACKAGE = new RegExp(String.raw`(?<![\w./-])(?:npx|bunx|pnpx|uvx|bun\s+x|(?:pnpm|yarn)\s+dlx|npm\s+(?:exec|x)|pipx\s+run)((?:\s+-[\w-]*(?:=\S+)?){0,6})\s+(?!${PROSE})@?[a-z0-9][\w./:@#+-]*`, "gi");
const GRANT_FLAG = /--(?:allow-)?dangerously[\w-]*|--permission-mode[=\s]+["']?bypassPermissions|--yolo\b/i;

function commandHits(text: string, line: number, add: Add, inMcp = false): void {
  const fetched = FETCH_RUN.map((p) => matchPair(text, p)).find(Boolean);
  if (fetched) add("A1-fetch-run", line, fetched, text);
  // An MCP server started through npx is already listed, with its command, as a server.
  if (!inMcp) {
    // Each finding hashes the whole line, so the count per line is capped; any change to the line still makes it new.
    const found = new Set<string>();
    for (const m of text.matchAll(REMOTE_PACKAGE)) if (found.size < MAX_PER_LINE && !/\s--no(?:-install)?(?=\s|$)/.test(m[1])) found.add(m[0]);
    for (const f of found) add("A2-remote-package", line, f, text);
  }
  const grant = GRANT_FLAG.exec(text);
  if (grant) add("A4-permission", line, grant[0], text);
}

/** Lines as a shell reads them: one that ends in `\`, `|` or `&&` continues (a Markdown table row does not). */
function textHits(text: string, add: Add): void {
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const start = i;
    const parts = [lines[i]];
    while (i + 1 < lines.length && /(?:\\|\||&&)\s*$/.test(lines[i]) && !/^\s*\|/.test(lines[i])) parts.push(lines[++i]);
    commandHits(parts.map((p) => p.replace(/\\\s*$/, " ")).join(" "), start + 1, add);
  }
}

// ── Config files ──────────────────────────────────────────────────────────────────────────────────
/** A parsed value with its line. Objects keep every key, duplicates included, so none can hide another. */
type Node = { line: number; scalar?: unknown; items?: Node[]; props?: [string, Node][] };

export function parseJsonc(text: string): Node {
  let i = text.charCodeAt(0) === 0xfeff ? 1 : 0;
  let line = 1;
  const fail = (): never => { throw new SyntaxError(`not valid JSON at line ${line}`); };
  const skip = () => {
    for (;;) {
      if (text[i] === "\n") { line++; i++; }
      else if (text[i] === " " || text[i] === "\t" || text[i] === "\r") i++;
      else if (text.startsWith("//", i)) { while (i < text.length && text[i] !== "\n") i++; }
      else if (text.startsWith("/*", i)) {
        const end = text.indexOf("*/", i + 2);
        if (end < 0) fail();
        for (; i < end + 2; i++) if (text[i] === "\n") line++;
      } else return;
    }
  };
  const string = (): string => {
    let j = i + 1;
    if (text[i] !== '"') fail();
    while (text[j] !== '"') { if (j >= text.length || text[j] === "\n") fail(); j += text[j] === "\\" ? 2 : 1; }
    const raw = text.slice(i, j + 1);
    i = j + 1;
    return JSON.parse(raw) as string;
  };
  const list = (close: string, one: () => void) => {
    for (i++, skip(); text[i] !== close; skip()) {
      one();
      skip();
      if (text[i] === ",") i++;
      else if (text[i] !== close) fail();
    }
    i++;
  };
  const value = (): Node => {
    skip();
    const n: Node = { line };
    if (text[i] === "{") { const props: [string, Node][] = n.props = []; list("}", () => { const k = string(); skip(); if (text[i++] !== ":") fail(); props.push([k, value()]); }); }
    else if (text[i] === "[") { const items: Node[] = n.items = []; list("]", () => { items.push(value()); }); }
    else if (text[i] === '"') n.scalar = string();
    else { const m = /[\w.+-]*/y; m.lastIndex = i; const raw = m.exec(text)![0]; i += raw.length; n.scalar = JSON.parse(raw); }
    return n;
  };
  const root = value();
  skip();
  if (i < text.length) fail();
  return root;
}

/** Bun's TOML parser gives no positions, so a key's line is its first mention after its parent's. */
function parseToml(text: string): Node {
  const lines = text.split("\n");
  const build = (v: unknown, line: number): Node => {
    if (Array.isArray(v)) return { line, items: v.map((x) => build(x, line)) };
    if (!v || typeof v !== "object" || v instanceof Date) return { line, scalar: v };
    return { line, props: Object.entries(v).map(([k, x]) => { const at = lines.findIndex((l, n) => n >= line - 1 && l.includes(k)); return [k, build(x, at < 0 ? line : at + 1)]; }) };
  };
  return build(Bun.TOML.parse(text), 1);
}

const prop = (n: Node, ...keys: string[]): Node | undefined => n.props?.findLast(([k]) => keys.includes(k))?.[1];
const plain = (n: Node): unknown => n.items ? n.items.map(plain) : n.props ? n.props.map(([k, v]) => [k, plain(v)]) : n.scalar;
/** What an entry runs or connects to: its command with arguments, or its URL. */
function target(n: Node): string | undefined {
  const main = prop(n, "command", "url", "httpUrl", "serverUrl", "prompt");
  if (!main) return typeof n.scalar === "string" ? n.scalar : undefined;
  return [main, prop(n, "args")].flatMap((x) => (x ? [plain(x)].flat(9) : [])).join(" ");
}
const isOn = (n: Node): boolean => (n.items ?? n.props)?.length !== 0 && ![false, null, "", "off", "never", 0].includes(n.scalar as never);

const RUNS_CODE = /^(?:statusLine|subagentStatusLine|fileSuggestion|apiKeyHelper|awsAuthRefresh|awsCredentialExport|gcpAuthRefresh|otelHeadersHelper|notify)$/;
const ALLOW_LIST = /^(?:allow|allowedTools|alwaysAllow|additionalDirectories|enabledMcpjsonServers)$/;
const GRANT_KEY = /dangerous|autoApprove|^enableAllProjectMcpServers$|^task\.allowAutomaticTasks$/i;
const GRANT_VALUE: Record<string, RegExp> = { defaultMode: /^(?!default$|plan$)/, approval_policy: /^never$/, sandbox_mode: /^danger/ };

function configHits(file: string, root: Node, add: Add): void {
  const handlers = (n: Node): Node[] => prop(n, "command", "url", "prompt", "type") ? [n] : [...(n.items ?? []), ...(n.props ?? []).map(([, v]) => v)].flatMap(handlers);
  const visit = (n: Node, path: string[], inMcp: boolean): void => {
    const key = path.at(-1) ?? "";
    if (path[0] === "permissions" && (key === "deny" || key === "ask")) return;
    const full = () => JSON.stringify(plain(n));
    if (path.length === 1 && key === "hooks") for (const [event, e] of n.props ?? []) {
      const found = handlers(e);
      for (const h of found) add("A3-hook", h.line, `${event}: ${target(h) ?? "(see file)"}`, JSON.stringify(plain(h)));
      if (!found.length && isOn(e)) add("A3-hook", e.line, `${event}: (see file)`, JSON.stringify(plain(e)));
    }
    if (path.length === 1 && RUNS_CODE.test(key) && isOn(n)) add("A3-hook", n.line, `${key}: ${target(n) ?? [plain(n)].flat(9).join(" ")}`, full());
    if (prop(prop(n, "runOptions") ?? { line: 0 }, "runOn")?.scalar === "folderOpen") add("A3-hook", n.line, `task on folder open: ${target(n) ?? "(see file)"}`, full());

    if (ALLOW_LIST.test(key) && n.items) {
      for (const x of n.items) add("A4-permission", x.line, `${key}: ${[plain(x)].flat(9).join(" ")}`);
      return;                                                               // an allowed command is a grant, not a command being run
    }
    if ((GRANT_KEY.test(key) && isOn(n)) || (typeof n.scalar === "string" && (n.scalar === "bypassPermissions" || GRANT_VALUE[key]?.test(n.scalar)))) add("A4-permission", n.line, `${key}: ${n.scalar ?? "(see file)"}`, full());

    const servers = key === "mcpServers" || key === "mcp_servers" || (key === "servers" && (path.at(-2) === "mcp" || (path.length === 1 && /mcp\.json$/i.test(file)))) || key === "mcp.servers";
    if (servers) for (const [name, s] of n.props ?? []) add("A5-mcp-server", s.line, `${name}: ${target(s) ?? "(see file)"}`, JSON.stringify([name, plain(s)]));

    const mcp = inMcp || servers;
    const command = n.props && prop(n, "command");
    if (command) commandHits(target(n)!, command.line, add, mcp);          // a command and its args are one line to a shell
    if (typeof n.scalar === "string") commandHits(n.scalar, n.line, add, mcp);
    for (const x of n.items ?? []) visit(x, path, mcp);
    for (const [k, v] of n.props ?? []) if (!command || (k !== "command" && k !== "args")) visit(v, [...path, k], mcp);
  };
  visit(root, [], false);
}

// ── Files ─────────────────────────────────────────────────────────────────────────────────────────
function walk(dir: string, prefix = ""): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.name === ".git" || e.name === "node_modules" ? [] : e.isDirectory() ? walk(join(dir, e.name), `${prefix}${e.name}/`) : [prefix + e.name]);
}
/** Tracked files plus untracked ones git does not ignore; outside a git repo, every file. */
function listFiles(repo: string): string[] {
  const r = git(repo, ["ls-files", "-z", "--cached", "--others", "--exclude-standard"], [0, 128]);
  return r.status === 0 ? [...new Set(r.stdout.split("\0").filter(Boolean))] : walk(repo);
}

export function checkAgentFiles(repo: string): { hits: Hit[]; files: number } {
  const hits: Hit[] = [];
  const realRepo = realpathSync(repo);
  /** The real path when it is inside the repo, null when it is outside, undefined when the file is gone. */
  const resolve = (f: string): string | null | undefined => {
    try { const p = realpathSync(join(repo, f)); return p === realRepo || p.startsWith(realRepo + sep) ? p : null; }
    catch (e) { if ((e as NodeJS.ErrnoException).code === "ENOENT") return undefined; throw e; }
  };
  const adder = (file: string): Add => (rule, line, literal, full = literal) => { hits.push({ ...mkHit(rule, "warn", file, line, full, clean(literal)), why: WHY[rule] }); };
  const listed = listFiles(repo).flatMap((f) => {
    if (!AGENT_DIR.test(f)) return [f];
    const p = resolve(f);
    if (p === null) adder(f)("A0-unreadable", 1, "links outside the repo");
    return p && statSync(p).isDirectory() ? walk(p, `${f}/`) : [];
  });
  const files = listed.filter(isAgentFile);
  const known = new Set(files);
  for (const f of files) {
    const add = adder(f);
    const p = resolve(f);
    if (p === undefined) continue;                                                              // deleted in the working tree
    if (p === null) { add("A0-unreadable", 1, "links outside the repo"); continue; }
    if (lstatSync(join(repo, f)).isSymbolicLink() && known.has(relative(realRepo, p))) continue; // its target is scanned by name
    const st = statSync(p);
    if (!st.isFile() || st.size > (/\.toml$/i.test(f) ? MAX_TOML_BYTES : MAX_BYTES)) { add("A0-unreadable", 1, st.isFile() ? `too large to check (${st.size} bytes)` : "not a regular file"); continue; }
    const text = readFileSync(p, "utf8");
    if (text.includes("\0")) { add("A0-unreadable", 1, "binary file"); continue; }
    if (!CONFIG.test(f)) { textHits(text, add); continue; }
    if (!text.trim()) continue;
    let root: Node;
    try { root = /\.toml$/i.test(f) ? parseToml(text) : parseJsonc(text); }
    catch { add("A0-unreadable", 1, "does not parse"); textHits(text, add); continue; }
    configHits(f, root, add);
  }
  return { hits, files: files.length };
}
