// plumbline engine: finds configuration values that were typed into code instead of living in the
// repo's one config home. Library entry point; the CLI is src/cli.ts.
//
// Rule: each repo has one config home (a config file plus the one typed module that loads and validates
// it). Every tunable is defined there with its default; only values that vary by host or deploy get an
// override; a config home does not exempt host literals.
//
// Tiers: "warn" checks (H1 H2 H3 D1a) are precise enough to show an author at write time and to gate CI
// against a baseline. "advisory" checks (D1c D2 D3 K-* N) are report lines only and never fail anything.
// Secrets and env reads outside the loader belong to gitleaks and each repo's linter; they are not
// reimplemented here.
import { readFileSync, readdirSync, statSync, lstatSync, realpathSync, openSync, fstatSync, closeSync, constants } from "node:fs";
import { join, basename, normalize, sep } from "node:path";
import { homedir } from "node:os";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { isIPv4, isIPv6 } from "node:net";

export type Tier = "warn" | "advisory";
// `fp` is the baseline fingerprint: rule + file + hash of the literal and the whole whitespace-normalized
// line. `text` is a display copy, cut to 150 characters; it is never printed by the CLI unless --json.
export type Hit = { rule: string; tier: Tier; file: string; line: number; text: string; literal: string; fp: string; value?: string };
// `value` is the raw matched value where `literal` is a description of it (D1a: `--flag value (bound to KEY)`),
// so a caller that redacts detected values can remove the value itself.
export type Directives = {
  homes: Set<string>;
  registries: Set<string>;
  binds: { key: string; flag: string; at: string }[];
  installedAs: { path: string; file: string }[];
};

// ── Fleet host names: configuration, never typed into this package ────────────────────────────────
// Sources, merged: PLUMBLINE_HOSTS (comma or whitespace separated), the file named by
// PLUMBLINE_HOSTS_FILE (one name per line, # comments), the entry names of the directory named by
// PLUMBLINE_HOSTS_DIR, and ${XDG_CONFIG_HOME:-~/.config}/plumbline/hosts.
// A source that is absent adds nothing; one that is there but cannot be read is a ConfigError, so a
// permissions slip never shrinks the host list without a word.

/** A configuration problem: the CLI reports it and exits 2. Messages name a source by a fixed label,
 *  never by its path or contents, since either can carry a private host name. */
export class ConfigError extends Error {}

/** Whether `path` exists. Only ENOENT/ENOTDIR count as absent: a path that is there but cannot be
 *  reached (EACCES and the like) is a ConfigError. */
export function present(path: string, what: string): boolean {
  try {
    statSync(path);
    return true;
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    if (code === "ENOENT" || code === "ENOTDIR") return false;
    throw new ConfigError(`${what} cannot be read (${code ?? "error"})`);
  }
}

/** A config file's text. Opened non-blocking and checked on the open descriptor, so a FIFO or device
 *  (even one swapped in after a path check) is a ConfigError rather than a read that blocks forever. */
export function readConfigText(file: string, what: string): string {
  let fd: number;
  try {
    fd = openSync(file, constants.O_RDONLY | constants.O_NONBLOCK);
  } catch (e) {
    throw new ConfigError(`${what} cannot be read (${(e as NodeJS.ErrnoException).code ?? "error"})`);
  }
  try {
    if (!fstatSync(fd).isFile()) throw new ConfigError(`${what} is not a regular file`);
    try {
      return readFileSync(fd, "utf8");
    } catch (e) {
      throw new ConfigError(`${what} cannot be read (${(e as NodeJS.ErrnoException).code ?? "error"})`);
    }
  } finally {
    closeSync(fd);
  }
}

const HOST_TOKEN = /^[A-Za-z0-9][A-Za-z0-9-]*$/;
const namesFromText = (t: string) => t.split("\n").map((s) => s.replace(/#.*/, "").trim()).filter(Boolean);

/** Names in a hosts file (one per line, # comments). Absent: none. */
export function hostsFromFile(file: string, what: string): string[] {
  return present(file, what) ? namesFromText(readConfigText(file, what)) : [];
}

/** Entry names of a hosts directory. Absent: none; not a directory, or unreadable: ConfigError. */
export function hostsFromDir(dir: string, what: string): string[] {
  if (!present(dir, what)) return [];
  try {
    return readdirSync(dir).filter((n) => !n.startsWith("."));
  } catch (e) {
    throw new ConfigError(`${what} cannot be listed (${(e as NodeJS.ErrnoException).code ?? "error"})`);
  }
}

export function fleetHosts(env: NodeJS.ProcessEnv = process.env): string[] {
  const names: string[] = [];
  if (env.PLUMBLINE_HOSTS) names.push(...env.PLUMBLINE_HOSTS.split(/[\s,]+/).filter(Boolean));
  if (env.PLUMBLINE_HOSTS_FILE) names.push(...hostsFromFile(env.PLUMBLINE_HOSTS_FILE, "$PLUMBLINE_HOSTS_FILE"));
  const xdg = join(env.XDG_CONFIG_HOME || join(env.HOME || homedir(), ".config"), "plumbline", "hosts");
  names.push(...hostsFromFile(xdg, "${XDG_CONFIG_HOME:-~/.config}/plumbline/hosts"));
  if (env.PLUMBLINE_HOSTS_DIR) names.push(...hostsFromDir(env.PLUMBLINE_HOSTS_DIR, "$PLUMBLINE_HOSTS_DIR"));
  return [...new Set(names.filter((n) => HOST_TOKEN.test(n)))];
}
const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// ── File classes ──────────────────────────────────────────────────────────────────────────────────
export const CODE = /\.(ts|tsx|mts|cts|js|mjs|cjs|jsx|sh|bash|zsh|py|service|timer|socket|path|toml|ya?ml|conf|nft)$|(^|\/)(bin|host|ops|scripts?)\/[^/.]+$|(^|\/)Dockerfile$/i;
export const TEST = /(^|\/)(__tests__|tests?|fixtures?|__fixtures__|testdata|testing|test-support|e2e|stories|__snapshots__|mocks?|evals?|examples?)(\/|$)|\.(test|spec|stories)\.[a-z]+$|(^|\/)test-(setup|helpers?|utils?)\.[a-z]+$|(^|\/)test_[^/]+\.py$|_test\.py$/i;
export const GEN = /(^|\/)(dist|build|generated|\.next|coverage|archive|experiments|trials|node_modules|vendor)\//i;
export const DOCS = /\.(md|mdx|txt)$|(^|\/)(docs?|plans?|notes?|adrs?|decisions)\//i;
export const ENV_FORMAT = /(^|\/)([^/]*\.env(\.[a-z]+)?|\.env\.example|[^/]*\.env\.example)$/i;
export const CONVENTION_HOME = /(^|\/)(config\.(env|ts|toml|json|ya?ml)|\.env\.example|[^/]*\.env\.example|src\/config\.ts|src\/config\/[^/]+)$/i;
const SHELL_FILE = /\.(sh|bash|zsh)$|(^|\/)(bin|host|ops|scripts?)\/[^/.]+$/;

// OS, tool and CI variables: never "undeclared config", never duplicate-default findings.
export const OS_ENV = /^(HOME|PATH|USER|LOGNAME|SHELL|PWD|OLDPWD|TMPDIR|TMP|TEMP|LANG|LC_[A-Z]+|TERM|EDITOR|VISUAL|HOSTNAME|TZ|XDG_[A-Z_]+|DBUS_SESSION_BUS_ADDRESS|ZDOTDIR|SSH_[A-Z_]+|GIT_[A-Z_]+|GITHUB_[A-Z_]+|RUNNER_[A-Z_]+|BUILDKITE[A-Z_]*|CI|NODE_ENV|NODE_OPTIONS|BUN_[A-Z_]+|NPM_[A-Z_]+|CLAUDE_[A-Z_]+|CODEX_[A-Z_]+|T3_[A-Z_]+|SUDO_[A-Z_]+|DEBUG|VERBOSE|NO_COLOR|FORCE_COLOR|CREDENTIALS_DIRECTORY|INVOCATION_ID|SYSTEMD_[A-Z_]+|DISPLAY|WAYLAND_DISPLAY|BASH_REMATCH|BASH_SOURCE|NVM_DIR|LINENO|RANDOM|SECONDS|EPOCHSECONDS|IFS|PPID|UID|EUID|BASHPID)$/;
// Generic probe and documentation addresses: not one host's value.
export const GENERIC_IPS = new Set(["10.0.0.1", "172.16.0.1", "192.168.1.1", "192.168.0.1", "100.100.100.100", "10.0.0.0", "100.64.0.0", "172.16.0.0", "192.168.0.0"]);

// ── Comment stripping (strings are kept: host literals live in strings) ──────────────────────────
// A `/` opens a regex literal only where an operand is expected; elsewhere it divides or closes a JSX
// tag, and after TypeScript's postfix `!`, spaced or not: a `!` is a prefix only if no value precedes it. The closing `/` may not be followed by `/`, `*`, a quote or a
// non-flag letter, so a division misread never eats into a comment or a string.
const BEFORE_REGEX = /(?:^|[(,=:[&|?{;*%^~]|!(?<![\w$\u0080-\uffff)\]!}"'`]\s*!)(?:\s*!)*|(?<![.\w$])(?:return|typeof|case|throw|delete|void|in|of|new|instanceof|yield|await|else|do)\s+!(?:\s*!)*|=>|(?<!\+)\+|(?<!-)-|(?<![.\w$])(?:return|typeof|case|throw|delete|void|in|of|new|instanceof|yield|await|else|do))$/;
const REGEX_LITERAL = /^\/(?![*/])(?:\\.|\[(?:\\.|[^\]\\])*\]|[^/\\[])+\/(?![*/])(?=([dgimsuvy]*))\1(?![\w$"'`])/;
export function stripComments(file: string, text: string): string[] {
  const jsLike = /\.(ts|tsx|mts|cts|js|mjs|cjs|jsx)$/i.test(file);
  const out: string[] = [];
  let inBlock = false;
  // JS template strings nest (`a ${ `b` } c`) and span lines, so they live on a stack that survives the
  // line break: "tpl" is template text, a number is an open `${` with that many unclosed braces.
  const stack: ("tpl" | number)[] = [];
  for (const raw of text.split("\n")) {
    let line = "";
    let q: string | null = null;           // an open '...' or "..." string; these never span lines
    let end = 0;                           // just past the last code token in `raw`: the regex lookbehind
    for (let i = 0; i < raw.length; i++) {
      const c = raw[i], n = raw[i + 1];
      const top = stack[stack.length - 1];
      if (inBlock) { if (c === "*" && n === "/") { inBlock = false; i++; } continue; }
      if (q) { line += c; if (c === "\\") { line += n ?? ""; i++; } else if (c === q) q = null; continue; }
      if (jsLike && top === "tpl") {
        line += c;
        if (c === "\\") { line += n ?? ""; i++; }
        else if (c === "`") { stack.pop(); end = i + 1; }
        else if (c === "$" && n === "{") { line += n; i++; stack.push(0); end = i + 1; }
        continue;
      }
      if (c === '"' || c === "'") { q = c; line += c; end = i + 1; continue; }
      if (jsLike) {
        if (c === "`") { stack.push("tpl"); line += c; end = i + 1; continue; }
        if (c === "/" && n === "/") break;
        if (c === "/" && n === "*") { inBlock = true; i++; continue; }
        if (c === "/") {
          const before = raw.slice(Math.max(0, end - 64), end); // never reread `line`: that is quadratic
          const m = BEFORE_REGEX.test(before) && !(before === "" && n === ">") ? REGEX_LITERAL.exec(raw.slice(i, i + 2000)) : null;
          if (m) { line += m[0]; i += m[0].length - 1; end = i + 1; continue; }
        }
        if (typeof top === "number") {
          if (c === "{") stack[stack.length - 1] = top + 1;
          else if (c === "}") { if (top === 0) stack.pop(); else stack[stack.length - 1] = top - 1; }
        }
      } else if (c === "`") { q = c; line += c; continue; }
      else if (c === "#" && (i === 0 || /\s/.test(raw[i - 1]))) break;
      line += c;
      if (c !== " " && c !== "\t") end = i + 1;
    }
    out.push(line);
  }
  return out;
}

// ── Rules on one line of code ─────────────────────────────────────────────────────────────────────
export type LineRule = { rule: string; re: RegExp; keep?: (literal: string) => boolean };
const validIp = (ip: string) => ip.split(".").every((o) => Number(o) <= 255) && !GENERIC_IPS.has(ip);
export function lineRules(hosts: string[]): LineRule[] {
  const hostAlt = hosts.map(esc).join("|");
  // A configured host as a whole token: after user@ or //, or as the target of ssh/mosh.
  const fleet = hostAlt ? `|(?:(?<=@)|(?<=\\/\\/)|(?<=\\b(?:ssh|mosh)\\s+(?:-[A-Za-z]+\\s+)*))(?:${hostAlt})(?:\\.local)?(?![\\w-])(?!\\.ts\\b)` : "";
  return [
    // The directory is case-sensitive (/Users, /home): lowercase /users/me is an API route, not a home.
    // The name after it is any case, and the placeholder names are matched without regard to case.
    { rule: "H1-home-path", re: /(?<![\w$.{])\/(?:Users|home)\/(?!<)[A-Za-z][A-Za-z0-9_.-]*[A-Za-z0-9_-]/g, keep: (l) => !/^\/(?:Users|home)\/(?:your_user|runner|linuxbrew|user|example|shared)(?![A-Za-z0-9_-])/i.test(l) },
    // Not followed by another digit or octet, or by a CIDR suffix (/8, /24); a URL path is still a hit.
    { rule: "H2-private-ip", re: /(?<![\d.\w])(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3})(?!\d|\.\d|\/(?:3[0-2]|[12]?\d)(?![\w.-]))/g, keep: validIp },
    // The URL authority form: the `//` must not follow a host, port or path, where it is only a doubled slash.
    { rule: "H2-private-ip", re: /(?<=(?<![\w.%~\]\/-])\/\/|@)(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3})(?!\d|\.\d)/g, keep: validIp },
    { rule: "H3-fleet-host", re: new RegExp(`[a-z0-9-]+\\.[a-z0-9-]+\\.ts\\.net\\b${fleet}`, "gi") },
  ];
}
// D1a: a literal value for a bound flag. Passing forms: `--flag value`, `--flag=value`, `--flag "value"`
// after whitespace or `(`, and an argument array `"--flag", "value"`. Inside one quoted string
// (`grep '--flag warn'`) the flag is being matched, not passed. A value that starts with `$` passes.
const BIND_VALUE = String.raw`([A-Za-z0-9][\w.:/@-]{0,60})`;
export function bindRegexes(flag: string): RegExp[] {
  const f = esc(flag);
  return [
    new RegExp(String.raw`(?:^|(?<=[\s(]))${f}(?:[ \t]+|=)(["'\`]?)${BIND_VALUE}\1(?![\w$])`, "g"),
    new RegExp(String.raw`(?<=["'\`])${f}["'\`]\s*,\s*(["'\`])${BIND_VALUE}\1`, "g"),
  ];
}
// D2: a named tunable DEFINITION at statement start (not a use in an expression).
const D2_DEF = /^\s*(?:export\s+)?(?:const|let|var|readonly|static)?\s*([A-Z][A-Z0-9_]*(?:TIMEOUT|RETRIES|RETRY|INTERVAL|TTL|LIMIT|MAX|MIN|CONCURRENCY|DELAY|WAIT|BACKOFF|PORT|THRESHOLD)[A-Z0-9_]*)\s*(?::\s*[A-Za-z<>[\] |]+)?\s*=\s*(\d[\d_.]*(?:\s*\*\s*[\d_.]+)*)\s*;?\s*$/;
const SH_TUNABLE = /^\s*(?:export\s+|readonly\s+|local\s+)?([A-Z][A-Z0-9_]*(?:TIMEOUT|RETRIES|RETRY|INTERVAL|TTL|LIMIT|MAX|MIN|CONCURRENCY|DELAY|WAIT|BACKOFF|PORT|THRESHOLD|SLEEP|SEC|SECS)[A-Z0-9_]*)=["']?(\d+[a-z]?)["']?\s*$/;
// N: a duration key with no unit suffix. New keys say their unit: _MS, _SEC, _BYTES (and the like).
const UNITLESS = /^(?!.*(?:_MS|_SEC|_SECS|_SECONDS|_S|_MIN|_MINUTES|_H|_HOURS|_DAYS|_BYTES|_KB|_MB|_GB|_KIB|_MIB|_GIB)$)[A-Z][A-Z0-9_]*(?:TIMEOUT|INTERVAL|TTL|DELAY|WAIT|BACKOFF|MAX_AGE|SLEEP|GRACE|COOLDOWN)$/;

// Env reads and defaults
const SH_DEF = /\$\{([A-Z][A-Z0-9_]{2,}):?[-=]([^}]*)\}/g;
const SH_READ = /\$\{?([A-Z][A-Z0-9_]{2,})\b/g;
const JS_READ = /(?:process\.env|Bun\.env|import\.meta\.env)(?:\.|\[["'`])([A-Z][A-Z0-9_]{2,})/g;
const JS_DEF = /(?:process\.env|Bun\.env|import\.meta\.env)(?:\.|\[["'])([A-Z][A-Z0-9_]{2,})(?:["']\])?\s*(?:\?\?|\|\|)\s*(["'`][^"'`]*["'`]|\d[\d_]*)/g;
const PY_READ = /os\.(?:environ(?:\.get)?|getenv)\s*[\[(]\s*["']([A-Z][A-Z0-9_]{2,})["']/g;
const PY_DEF = /os\.(?:environ\.get|getenv)\(\s*["']([A-Z][A-Z0-9_]{2,})["']\s*,\s*(["'][^"']*["']|\d+)/g;

// ── Directives ────────────────────────────────────────────────────────────────────────────────────
// A directive is a whole comment line, behind any comment marker, with nothing else on it:
//   plumbline: home [path]          this file (or path, e.g. a comment-less JSON file) is a config home
//   plumbline: registry             a deliberate table of host or model values; host literals allowed
//   plumbline: bind KEY --flag      --flag takes its value from KEY; a literal value for it is a finding
//   plumbline: installed-as /abs    this file is installed at /abs on hosts (an env-format override home)
// A line with anything else after the arguments (like the explanations above) is not a directive.
export const emptyDirectives = (): Directives => ({ homes: new Set(), registries: new Set(), binds: [], installedAs: [] });
const DIRECTIVE = /^[ \t]*(#|\/\/|--|\/\*|\*)[ \t]*plumbline:[ \t]*(home|registry|bind|installed-as)\b(.*)$/;
const PATH_ARG = /^[\w.@/-]+$/;
const FLAG_ARG = /^--[a-z][a-z0-9-]*$/;
// Only lines that are entirely comment count: a directive-looking line inside a string is not one.
// The identity of an external directives file: no tracked path can hold a NUL.
const externalId = (path: string) => `\0${basename(path)}`;
// `as` is the identity file-scoped directives (home, registry, installed-as) attach to; it defaults to
// `file`, whose extension picks the comment syntax. An external directives file gets an identity that
// cannot equal a repo path, so its registry marker never exempts a repo file of the same name.
export function parseDirectives(file: string, text: string, d: Directives, as: string = file): Directives {
  if (!text.includes("plumbline:")) return d;
  const raw = text.split("\n");
  const code = stripComments(file, text);
  const dashComments = /\.(sql|lua)$/i.test(file);
  raw.forEach((ln, i) => {
    const m = DIRECTIVE.exec(ln);
    if (!m) return;
    if (m[1] === "--" ? !dashComments : (code[i] ?? "").trim() !== "") return;
    const body = m[1] === "/*" || m[1] === "*" ? m[3].replace(/\*\/\s*$/, "") : m[3];
    const args = body.trim().split(/\s+/).filter(Boolean);
    if (m[2] === "home" && args.length <= 1 && (!args[0] || PATH_ARG.test(args[0]))) d.homes.add(args[0] ? normalize(args[0]) : as);
    else if (m[2] === "registry" && args.length === 0) d.registries.add(as);
    else if (m[2] === "bind" && args.length === 2 && /^[A-Z][A-Z0-9_]*$/.test(args[0]) && FLAG_ARG.test(args[1])) d.binds.push({ key: args[0], flag: args[1], at: as });
    else if (m[2] === "installed-as" && args.length === 1 && args[0].startsWith("/") && PATH_ARG.test(args[0])) d.installedAs.push({ path: args[0], file: as });
  });
  return d;
}
export const isRegistryText = (file: string, text: string) => parseDirectives(file, text, emptyDirectives()).registries.has(file);

// Baseline fingerprint. Line numbers are left out so edits elsewhere in the file do not churn it. The
// whole line is hashed, so a different line with the same literal is new; an identical copy of a
// baselined line is caught by occurrence counts (see newSinceBaseline).
const fpOf = (rule: string, file: string, literal: string, fullLine: string) =>
  `${rule}|${file}|${createHash("sha1").update(`${literal}\u0000${fullLine.trim().replace(/\s+/g, " ")}`).digest("hex").slice(0, 12)}`;
export const fingerprint = (h: Hit) => h.fp;
const mkHit = (rule: string, tier: Tier, file: string, line: number, rawLine: string, literal: string): Hit =>
  ({ rule, tier, file, line, text: rawLine.trim().slice(0, 150), literal, fp: fpOf(rule, file, literal, rawLine) });
/** Hits beyond what the baseline accepts. The baseline is a multiset: N copies of a fingerprint accept N hits. */
export function newSinceBaseline(hits: Hit[], baseline: string[]): Hit[] {
  const left = new Map<string, number>();
  for (const f of baseline) left.set(f, (left.get(f) ?? 0) + 1);
  return hits.filter((h) => { const n = left.get(h.fp) ?? 0; if (n > 0) { left.set(h.fp, n - 1); return false; } return true; });
}
export function parseBaseline(json: string): string[] {
  const v = JSON.parse(json);
  if (!Array.isArray(v) || !v.every((x) => typeof x === "string" && /^[\w-]+\|[\s\S]+\|[0-9a-f]{12}$/.test(x))) throw new Error("plumbline: baseline must be a JSON array of fingerprint strings");
  return v;
}

/** Runs git and throws unless the exit status is allowed: a failed git call must never read as "no findings". */
function git(repo: string, args: string[], ok: number[] = [0], timeoutMs?: number): { status: number; stdout: string } {
  // timeoutMs bounds a caller that must not stall (the write-time guard); a timeout throws like any git failure.
  const r = spawnSync("git", ["-C", repo, "-c", "core.quotePath=false", ...args], { encoding: "utf8", maxBuffer: 1 << 30, ...(timeoutMs ? { timeout: timeoutMs, killSignal: "SIGKILL" as const } : {}) });
  if (r.error) throw r.error;
  if (!ok.includes(r.status ?? -1)) throw new Error(`plumbline: git ${args[0]} failed in ${repo} (exit ${r.status}): ${(r.stderr || "").trim().split("\n")[0]}`);
  return { status: r.status ?? -1, stdout: r.stdout };
}
export const scannable = (f: string) => (CODE.test(f) || ENV_FORMAT.test(f) || CONVENTION_HOME.test(f)) && !TEST.test(f) && !GEN.test(f) && !DOCS.test(f);
const isEnvFormat = (f: string, d: Directives) => ENV_FORMAT.test(f) || basename(f) === "config.env" || d.installedAs.some((x) => x.file === f);

// v0.1.9's reading, kept as a second condition: a flag it reported is never skipped now.
function quotedAfterGrep(ln: string, at: number): boolean {
  const cmd = /(?:^|[\s;|&(])(?:e|f)?grep\b|(?:^|[\s;|&(])rg\b/g;
  let m: RegExpExecArray | null, start = -1;
  while ((m = cmd.exec(ln)) && m.index < at) start = m.index;
  if (start < 0 || /[;|&]/.test(ln.slice(start + 1, at).replace(/'[^']*'|"[^"]*"/g, ""))) return false;
  let q: string | null = null;
  for (let i = start; i < at; i++) { const c = ln[i]; if (q) { if (c === q) q = null; } else if (c === "'" || c === '"') q = c; }
  return q !== null;
}

// The index of the command word: past shell keywords, a YAML key, VAR=value and wrappers with their options.
function commandWord(words: string[]): number {
  let i = 0, wrapped = false;
  for (; i < words.length; i++) {
    const w = words[i];
    if (/^(xargs|sudo|env|command|exec|git)$/.test(w)) wrapped = true;
    else if (wrapped && /^-[nILPduC]$/.test(w) && !/^([ef]?grep|rg)$/.test(words[i + 1] ?? "")) i++;
    else if (!(/^(if|then|elif|else|while|until|do|time|!|\{|-|RUN|[\w-]+:|[A-Za-z_]\w*\+?=.*)$/.test(w) || (wrapped && w.startsWith("-")))) break;
  }
  return i;
}

// Whether the word being read after `args` (a grep or rg command's words so far) is a search pattern:
// the value of -e/--regexp, or else the first operand.
function isPatternWord(args: string[], word: string, rg: boolean): boolean {
  let explicit = false, operands = 0, options = true;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (!options || !/^-./.test(a)) operands++;
    else if (a === "--") options = false;
    else if (/^(-[^-]*e|--regexp)$/.test(a)) { if (i === args.length - 1) return true; explicit = true; i++; }
    else if (/^--regexp=/.test(a)) explicit = true;
    else if (/^(-[^-]*f|--file)$/.test(a)) { explicit = true; i++; }
    else if (/^(-[^-]*[mABCdDgtTMj]|--(max-count|glob|iglob|type|type-not|context|after-context|before-context|include|exclude|exclude-dir|exclude-from|ignore-file|label|max-depth|max-columns|max-filesize|replace|encoding|sort|sortr|threads|type-add|pre|pre-glob))$/.test(a) || (rg && /^-[^-]*[rE]$/.test(a))) i++;
  }
  return /^(-[^-]*e|--regexp=)/.test(word) || (!explicit && operands === 0);
}

// True when position `at` sits inside a quoted grep or rg pattern: there the flag text is being searched
// for, not passed. Reads the line as a shell would, so `$(...)` and backticks are commands of their own.
function inSearchPattern(s: string, at: number): boolean {
  type Frame = { words: string[]; word: string; q: string; from: number; tick: boolean };
  let f: Frame = { words: [], word: "", q: "", from: 0, tick: false };
  const outer: Frame[] = [];
  const endWord = () => { if (f.word) f.words.push(f.word); f.word = ""; };
  for (let i = 0; i < at; i++) {
    const c = s[i];
    if (c === "\\" && f.q !== "'") f.word += s[++i] ?? "";
    else if (f.q === "'") { if (c === f.q) f.q = ""; else f.word += c; }
    else if (outer.length && !f.q && c === (f.tick ? "`" : ")")) f = outer.pop()!;
    else if ((c === "$" && s[i + 1] === "(") || c === "`" || (c === "(" && !f.q)) {
      outer.push(f);
      f = { words: [], word: "", q: "", from: 0, tick: c === "`" };
      if (c === "$") i++;
    } else if (f.q) { if (c === f.q) f.q = ""; else f.word += c; }
    else if (c === '"' || c === "'") { f.q = c; f.from = i + 1; }
    else if (/[;|&)]/.test(c)) { f.words = []; f.word = ""; }
    else if (/\s/.test(c)) endWord();
    else f.word += c;
  }
  if (!f.q) return false;
  const cmd = commandWord(f.words), name = f.words[cmd] ?? "";
  if (/^([ef]?grep|rg)$/.test(name) && isPatternWord(f.words.slice(cmd + 1), f.word, name === "rg")) return true;
  // The quoted text may itself be a command line: sh -c '... | grep ...'.
  const inner = s.slice(f.from, at);
  const text = f.q === '"' ? inner.replace(/\\(["\\$`])/g, "$1") : inner;
  return inSearchPattern(text, text.length);
}

// ── Warn-tier scan of one file: shared by check, staged and added, so all three agree ─────────────
export function warnHits(file: string, text: string, d: Directives, rules: LineRule[], opts: { registry?: boolean } = {}): Hit[] {
  if (isEnvFormat(file, d)) return [];                      // host values belong in env-format override files
  const registry = opts.registry || d.registries.has(file);
  const raw = text.split("\n");
  const out: Hit[] = [];
  const binds = d.binds.map((b) => ({ ...b, res: bindRegexes(b.flag) }));
  stripComments(file, text).forEach((ln, i) => {
    const line = i + 1, rawLine = raw[i] ?? "";
    // One hit per rule, literal and position: two regexes of one rule matching the same text count once,
    // and a second copy of the literal elsewhere on the line counts again.
    const seen = new Set<string>();
    if (!registry) for (const r of rules) for (const m of ln.matchAll(r.re)) {
      const k = `${r.rule}\u0000${m.index}\u0000${m[0]}`;
      if ((!r.keep || r.keep(m[0])) && !seen.has(k)) { seen.add(k); out.push(mkHit(r.rule, "warn", file, line, rawLine, m[0])); }
    }
    for (const b of binds) for (const re of b.res) for (const m of ln.matchAll(re)) {
      if (quotedAfterGrep(ln, m.index ?? 0) && inSearchPattern(ln, m.index ?? 0)) continue;
      out.push({ ...mkHit("D1a-bound-flag-literal", "warn", file, line, rawLine, `${b.flag} ${m[2]} (bound to ${b.key})`), value: m[2] });
    }
  });
  return out;
}

// D3: the connection targets on each line, as host:port inside one literal (including scheme URLs with a
// single-label host and bracketed IPv6), or as a `host` and `port` pair in either order within one object
// or YAML mapping (within three lines). A host that ends in a file extension is a file:line reference.
const D3_HOST = String.raw`(?:localhost|\[[0-9a-f:.]+\]|[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)+)`;
const D3_IPV6_BARE = String.raw`[0-9a-f.]*:[0-9a-f.]*:[0-9a-f:.]*`;
const D3_PAIR_HOST = String.raw`\[[0-9a-f:.]+\]|${D3_IPV6_BARE}|[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)+|[a-z0-9](?:[a-z0-9-]*[a-z0-9])?`;
// The last lookahead drops `user.name:1234@host`, where the digits are a password.
const D3_INLINE = new RegExp(String.raw`(?<![\w.-])(${D3_HOST}):(\d{1,5})(?![\w:]|\.(?:[\w/?#]))(?![^\s"'\`/?#]{0,128}@)`, "gi");
const D3_SCHEME_SINGLE = /(?<![a-z0-9+.-])[a-z][a-z0-9+.-]{0,31}:\/\/(?:[^\s"'`/?#@]*@)?([a-z0-9](?:[a-z0-9-]*[a-z0-9])?):(\d{1,5})(?=$|[\s"'`/?#),;}\]]|\.(?![\w/?#]))/gi;
const D3_HOST_KEY = new RegExp(String.raw`(?<![\w$-])(?:(["'])host(?:name)?\1|host(?:name)?)\s*[:=](?![:=])\s*(["'\`])(${D3_PAIR_HOST})\2`, "gi");
const D3_HOST_KEY_YAML = new RegExp(String.raw`(?<![\w$-])(?:(["'])host(?:name)?\1|host(?:name)?)\s*(?:[:=](?![:=])\s*(["'\`])(${D3_PAIR_HOST})\2|:(?!:)\s*(${D3_PAIR_HOST})(?=\s*(?:$|[,}\]])))`, "gi");
const D3_PORT_KEY = /(?<![\w$-])(?:(["'])port\1|port)\s*[:=](?![:=])\s*(?:Number\(\s*)?(["'`]?)(\d{1,5})\2(?![\w.])/gi;
const D3_PORT_KEY_YAML = /(?<![\w$-])(?:(["'])port\1|port)\s*[:=](?![:=])\s*(?:Number\(\s*)?(?:(["'`])(\d{1,5})\2(?![\w.])|(\d{1,5})(?=\s*(?:$|[,}\]])))/gi;
const D3_YAML_NON_HOST = /^(?:null|true|false|yes|no|on|off)$/i;
const D3_YAML_DOC = /^\s*(?:---|\.\.\.)(?:\s|$)/;
const D3_TOML_SECTION = /^\s*(?:\[\[[^\]]+\]\]|\[[^\]]+\])\s*$/;
const D3_SECTION_FILE = /\.(toml|conf|service|timer|socket|path)$/i;
const D3_FILE_EXT = /\.(mdx?|txt|[mc]?[tj]s|[tj]sx|jsonc?|py|sh|bash|zsh|ya?ml|toml|sql|rs|go|rb|c|h|cc|hh|cpp|hpp|cxx|java|kts?|swift|cs|php|scala|lua|dart|vue|svelte|scss|xml|ini|cfg|properties|gradle|tf|proto|lock|log|html|css|service|timer|socket|path|conf|nft|env)$/i;
// The inline form does not read `image:` tags, or anything after the authority of a URL.
const d3Inline = (ln: string) => ln.replace(/(\bimage["']?\s*:\s*)["']?[^\s"',}]+/gi, "$1").replace(/((?<![\w.%~\]\/-])\/\/[^\s"'`\/?#]*)[\/?#][^\s"'`]*/g, "$1");
const yamlIndent = (ln: string) => /^(\s*)(?:-\s+)?/.exec(ln)![0].length;
const yamlDash = (ln: string) => /^\s*-\s+/.test(ln);
function receiverOf(ln: string, start: number): string {
  if (start === 0 || ln[start - 1] !== ".") return "";
  let i = start - 1;
  while (i > 0 && /[\w$.]/.test(ln[i - 1])) i--;
  return ln.slice(i, start - 1).replace(/^\.+|\.+$/g, "");
}
type D3LineInfo = {
  hosts: { start: number; end: number; host: string; owner: string }[];
  ports: { start: number; port: number; owner: string }[];
  pair: Int32Array;
};
function lowerBound(arr: { start: number }[], target: number): number {
  let lo = 0, hi = arr.length;
  while (lo < hi) { const mid = (lo + hi) >>> 1; if (arr[mid].start < target) lo = mid + 1; else hi = mid; }
  return lo;
}
function buildPairOf(msk: string): Int32Array {
  const pair = new Int32Array(msk.length).fill(-1);
  const stack: number[] = [];
  for (let k = 0; k < msk.length; k++) {
    const c = msk[k];
    if (c === "{" || c === "[" || c === "(") stack.push(k);
    else if (c === "}" || c === "]" || c === ")") {
      const open = stack.pop();
      if (open !== undefined) { pair[open] = k; pair[k] = open; }
    }
  }
  return pair;
}
// Replace interiors of strings (including multiline YAML strings, JS templates and backslash-newline
// continuations, Python/TOML triple-quoted strings, and JS regex literals) with spaces while preserving
// indices, and record open bracket depth at the start of each line.
function maskFile(lines: string[], file: string): { masked: string[]; depthAtStart: Int32Array } {
  const jsLike = /\.(ts|tsx|mts|cts|js|mjs|cjs|jsx)$/i.test(file);
  const yaml = /\.ya?ml$/i.test(file);
  const tripleQuote = /\.(py|toml)$/i.test(file);
  const masked: string[] = new Array(lines.length);
  const depthAtStart = new Int32Array(lines.length);
  const stack: ("tpl" | number)[] = [];
  let triple: string | null = null;
  let q: string | null = null;
  let openDepth = 0;
  for (let li = 0; li < lines.length; li++) {
    depthAtStart[li] = openDepth;
    const raw = lines[li];
    if (yaml && D3_YAML_DOC.test(raw)) q = null;
    let out = "", end = 0, cont = false;
    for (let i = 0; i < raw.length; i++) {
      const c = raw[i], n = raw[i + 1], top = stack[stack.length - 1];
      if (triple) {
        if (c === "\\" && triple === '"""') { out += i + 1 < raw.length ? "  " : " "; i++; continue; }
        if (raw.startsWith(triple, i)) { triple = null; out += "   "; i += 2; continue; }
        out += " ";
        continue;
      }
      if (q) {
        if (c === "\\" && (!yaml || q === '"')) {
          if (i === raw.length - 1 || (i === raw.length - 2 && n === "\r")) { cont = true; out += i + 1 < raw.length ? "  " : " "; i++; continue; }
          out += "  "; i++; continue;
        }
        if (yaml && q === "'" && c === "'" && n === "'") { out += "  "; i++; continue; }
        if (c === q) { q = null; out += c; end = i + 1; } else out += " ";
        continue;
      }
      if (jsLike && top === "tpl") {
        if (c === "\\") { out += i + 1 < raw.length ? "  " : " "; i++; continue; }
        if (c === "`") { stack.pop(); out += c; end = i + 1; continue; }
        if (c === "$" && n === "{") { stack.push(0); openDepth++; out += "${"; i++; end = i + 1; continue; }
        out += " ";
        continue;
      }
      if (tripleQuote && (c === '"' || c === "'") && n === c && raw[i + 2] === c) { triple = c + c + c; out += "   "; i += 2; continue; }
      if ((c === '"' || c === "'") && (!yaml || end === 0 || /[:,\-[{]/.test(raw[end - 1]))) { q = c; out += c; end = i + 1; continue; }
      if (jsLike && c === "`") { stack.push("tpl"); out += c; end = i + 1; continue; }
      if (!jsLike && !yaml && c === "`") { q = c; out += c; end = i + 1; continue; }
      if (jsLike && c === "/") {
        const before = raw.slice(Math.max(0, end - 64), end);
        const m = BEFORE_REGEX.test(before) && !(before === "" && n === ">") ? REGEX_LITERAL.exec(raw.slice(i, i + 2000)) : null;
        if (m) { out += " ".repeat(m[0].length); i += m[0].length - 1; end = i + 1; continue; }
      }
      if (jsLike && typeof top === "number") {
        if (c === "{") stack[stack.length - 1] = top + 1;
        else if (c === "}") { if (top === 0) stack.pop(); else stack[stack.length - 1] = top - 1; }
      }
      if (c === "{" || c === "[" || c === "(") openDepth++;
      else if ((c === "}" || c === "]" || c === ")") && openDepth > 0) openDepth--;
      out += c;
      if (c !== " " && c !== "\t") end = i + 1;
    }
    if (!yaml && !cont) q = null;
    masked[li] = out;
  }
  return { masked, depthAtStart };
}
// Find the matching `port` key at the same object/mapping depth as the `host` match on line `i`
// (up to three lines after or before `i`, stopping at enclosing brackets, blank lines, dedents,
// YAML document / list-item boundaries, TOML section headers, or another sibling `host` key).
function d3FindPort(
  lines: string[],
  raw: string[],
  masked: string[],
  getInfo: (j: number) => D3LineInfo,
  yaml: boolean,
  sectionFile: boolean,
  usedPorts: Set<string>,
  i: number,
  h: { start: number; end: number; owner: string },
  inBrace: boolean,
): { port: number; key: string } | null {
  const hostLineInd = lines[i].search(/\S/);
  const hostYamlInd = yamlIndent(lines[i]);
  const yamlBlock = yaml && !inBrace;

  // Forward: rest of line `i`, then up to 3 lines after.
  for (let j = i, depth = 0; j < Math.min(i + 4, lines.length); j++) {
    if (j > i) {
      if (!raw[j].trim() || (sectionFile && D3_TOML_SECTION.test(masked[j])) || (yaml && D3_YAML_DOC.test(lines[j]))) break;
      if (depth === 0 && lines[j].trim()) {
        if (yamlBlock) {
          if (yamlDash(lines[j]) && lines[j].search(/\S/) < hostYamlInd) break;
          const ind = yamlIndent(lines[j]);
          if (ind < hostYamlInd) break;
          if (ind > hostYamlInd) continue;
        } else if (!inBrace && lines[j].search(/\S/) < hostLineInd) break;
      }
    }
    const msk = masked[j], jInfo = getInfo(j), lo = j === i ? h.end : 0;
    let nextH = lowerBound(jInfo.hosts, lo), nextP = lowerBound(jInfo.ports, lo);
    let stop = false;
    for (let k = lo; k < msk.length; k++) {
      if (depth === 0) {
        while (nextH < jInfo.hosts.length && jInfo.hosts[nextH].start < k) nextH++;
        if (nextH < jInfo.hosts.length && jInfo.hosts[nextH].start === k && jInfo.hosts[nextH].owner === h.owner) { stop = true; break; }
        while (nextP < jInfo.ports.length && jInfo.ports[nextP].start < k) nextP++;
        if (nextP < jInfo.ports.length && jInfo.ports[nextP].start === k) {
          const p = jInfo.ports[nextP];
          if (p.owner === h.owner) {
            const key = `${j}:${p.start}`;
            if (!usedPorts.has(key)) return { port: p.port, key };
          }
        }
      }
      const c = msk[k];
      if (c === "{" || c === "[" || c === "(") {
        const close = jInfo.pair[k];
        if (close > k) {
          k = close;
          if (depth === 0) { nextH = lowerBound(jInfo.hosts, k + 1); nextP = lowerBound(jInfo.ports, k + 1); }
        } else depth++;
      } else if (c === "}" || c === "]" || c === ")") {
        if (depth === 0) { stop = true; break; }
        depth--;
        if (depth === 0) { nextH = lowerBound(jInfo.hosts, k + 1); nextP = lowerBound(jInfo.ports, k + 1); }
      }
    }
    if (stop) break;
  }

  // Backward: before `h.start` on line `i`, then up to 3 lines before.
  for (let j = i, depth = 0; j >= Math.max(0, i - 3); j--) {
    if (j < i) {
      if (!raw[j].trim() || (sectionFile && D3_TOML_SECTION.test(masked[j])) || (yaml && D3_YAML_DOC.test(lines[j]))) break;
      if (yamlBlock) {
        if (j === i - 1 && yamlDash(lines[i])) break;
        if (depth === 0 && lines[j].trim()) {
          const ind = yamlIndent(lines[j]);
          if (ind < hostYamlInd) break;
          if (ind > hostYamlInd) continue;
        }
      } else if (!inBrace && depth === 0 && lines[j].trim() && lines[j].search(/\S/) < hostLineInd) break;
    }
    const msk = masked[j], jInfo = getInfo(j), hi = j === i ? h.start : msk.length;
    let prevH = lowerBound(jInfo.hosts, hi) - 1, prevP = lowerBound(jInfo.ports, hi) - 1;
    let stop = false;
    for (let k = hi - 1; k >= 0; k--) {
      const c = msk[k];
      if (c === "}" || c === "]" || c === ")") {
        const open = jInfo.pair[k];
        if (open >= 0 && open < k) {
          k = open;
          if (depth === 0) { prevH = lowerBound(jInfo.hosts, k) - 1; prevP = lowerBound(jInfo.ports, k) - 1; }
          continue;
        }
        depth++;
        continue;
      } else if (c === "{" || c === "[" || c === "(") {
        if (depth === 0) { stop = true; break; }
        depth--;
        if (depth === 0) { prevH = lowerBound(jInfo.hosts, k) - 1; prevP = lowerBound(jInfo.ports, k) - 1; }
        continue;
      }
      if (depth === 0) {
        while (prevH >= 0 && jInfo.hosts[prevH].start > k) prevH--;
        if (prevH >= 0 && jInfo.hosts[prevH].start === k && jInfo.hosts[prevH].owner === h.owner) { stop = true; break; }
        while (prevP >= 0 && jInfo.ports[prevP].start > k) prevP--;
        if (prevP >= 0 && jInfo.ports[prevP].start === k) {
          const p = jInfo.ports[prevP];
          if (p.owner === h.owner) {
            const key = `${j}:${p.start}`;
            if (!usedPorts.has(key)) return { port: p.port, key };
          }
        }
      }
    }
    if (stop || (yamlBlock && j < i && yamlDash(lines[j]))) break;
  }
  return null;
}
function endpoints(lines: string[], raw: string[], file: string): { line: number; target: string }[] {
  const out: { line: number; target: string }[] = [];
  const seen = new Set<string>();                        // one site per target and line: D3 counts files
  const add = (line: number, host: string, port: number) => {
    if (port < 1 || port > 65535 || D3_FILE_EXT.test(host)) return;
    if (host.startsWith("[") && host.endsWith("]")) {
      const inner = host.slice(1, -1);
      if (!isIPv6(inner)) return;
      host = new URL(`http://[${inner}]/`).hostname;
    } else if (host.includes(":")) {
      if (!isIPv6(host)) return;
      host = new URL(`http://[${host}]/`).hostname;
    } else if (/^[\d.]+$/.test(host) && !isIPv4(host)) return;
    const target = `${host.toLowerCase()}:${port}`;
    if (!seen.has(`${line} ${target}`)) { seen.add(`${line} ${target}`); out.push({ line, target }); }
  };
  let hasHostWord = false;
  lines.forEach((ln, i) => {
    if (ln.includes(":")) {
      const clean = d3Inline(ln);
      for (const m of clean.matchAll(D3_INLINE)) add(i + 1, m[1], Number(m[2]));
      if (clean.includes("://")) for (const m of clean.matchAll(D3_SCHEME_SINGLE)) add(i + 1, m[1], Number(m[2]));
    }
    if (!hasHostWord && /host/i.test(ln)) hasHostWord = true;
  });
  if (!hasHostWord) return out;

  const yaml = /\.ya?ml$/i.test(file);
  const sectionFile = D3_SECTION_FILE.test(file);
  const hostRe = yaml ? D3_HOST_KEY_YAML : D3_HOST_KEY;
  const portRe = yaml ? D3_PORT_KEY_YAML : D3_PORT_KEY;
  const { masked, depthAtStart } = maskFile(lines, file);
  const lineInfos: (D3LineInfo | undefined)[] = new Array(lines.length);
  const getInfo = (j: number): D3LineInfo => {
    let info = lineInfos[j];
    if (info) return info;
    const ln = lines[j], msk = masked[j];
    const hosts: D3LineInfo["hosts"] = [];
    for (const hm of ln.matchAll(hostRe)) {
      if (hm[4] && D3_YAML_NON_HOST.test(hm[4])) continue;
      const op = hm.index + hm[0].search(/[:=]/);
      if (msk[op] !== ":" && msk[op] !== "=") continue;
      hosts.push({ start: hm.index, end: hm.index + hm[0].length, host: hm[3] ?? hm[4], owner: yaml ? "" : receiverOf(ln, hm.index) });
    }
    const ports: D3LineInfo["ports"] = [];
    for (const pm of ln.matchAll(portRe)) {
      const port = Number(pm[3] ?? pm[4]);
      if (port < 1 || port > 65535) continue;
      const op = pm.index + pm[0].search(/[:=]/);
      if (msk[op] !== ":" && msk[op] !== "=") continue;
      ports.push({ start: pm.index, port, owner: yaml ? "" : receiverOf(ln, pm.index) });
    }
    return (lineInfos[j] = { hosts, ports, pair: buildPairOf(msk) });
  };
  const usedPorts = new Set<string>();
  for (let i = 0; i < lines.length; i++) {
    if (!/host/i.test(lines[i])) continue;
    const info = getInfo(i);
    if (!info.hosts.length) continue;
    let curOpen = depthAtStart[i], prevPos = 0;
    for (const h of info.hosts) {
      for (let k = prevPos; k < h.start; k++) {
        const c = masked[i][k];
        if (c === "{" || c === "[" || c === "(") curOpen++;
        else if ((c === "}" || c === "]" || c === ")") && curOpen > 0) curOpen--;
      }
      prevPos = h.start;
      const p = d3FindPort(lines, raw, masked, getInfo, yaml, sectionFile, usedPorts, i, h, curOpen > 0);
      if (p) { usedPorts.add(p.key); add(i + 1, h.host, p.port); }
    }
  }
  return out;
}

// ── Repo check ────────────────────────────────────────────────────────────────────────────────────
export type CheckResult = { hits: Hit[]; homes: string[]; files: number };
export function check(repo: string, opts: { extraDirectives?: string; hosts?: string[] } = {}): CheckResult {
  const tracked = git(repo, ["ls-files", "-z"]).stdout.split("\0").filter(Boolean);
  // Only git's terminating newline goes: a directory name may itself end in a space.
  const realRepo = realpathSync(git(repo, ["rev-parse", "--show-toplevel"]).stdout.replace(/\n$/, ""));
  const scan = tracked.filter(scannable);
  // Symlinks (their target may be outside the repo), submodules and binary files are skipped on purpose.
  // Any other file that cannot be read stops the scan: an incomplete scan must not pass.
  const read = (f: string) => {
    const p = join(repo, f);
    let st;
    try { st = lstatSync(p); } catch (e) { if ((e as NodeJS.ErrnoException).code === "ENOENT") return null; throw e; } // deleted in the working tree
    if (!st.isFile()) return null;
    if (!realpathSync(p).startsWith(realRepo + sep)) return null;         // a parent directory links out of the repo
    const t = readFileSync(p, "utf8");
    return t.includes("\u0000") ? null : t;
  };
  const d = emptyDirectives();
  const texts = new Map<string, string>();
  for (const f of scan) { const t = read(f); if (t !== null) { texts.set(f, t); parseDirectives(f, t, d); } }
  if (opts.extraDirectives) parseDirectives(basename(opts.extraDirectives), readRegularFile(opts.extraDirectives, "extra directives"), d, externalId(opts.extraDirectives));
  for (const f of scan) if (CONVENTION_HOME.test(f)) d.homes.add(f);
  for (const x of d.installedAs) d.homes.add(x.file);
  const isHome = (f: string) => d.homes.has(f);

  const rules = lineRules(opts.hosts ?? fleetHosts());
  const hits: Hit[] = [];
  const declared = new Map<string, string>();     // key -> where declared (env-format home or unit Environment=)
  const reads = new Map<string, string[]>();       // key -> files reading it
  const defaults = new Map<string, Hit[]>();       // key -> default sites
  const quoted = new Set<string>();                // "KEY" string literals in code: a read only for keys the repo declares
  const unitDeclared = new Set<string>();          // declared by a unit's Environment= (the consumer may be external)
  const shellBare = new Set<string>();             // shell keys only ever read bare ($K): could be inherited locals, not env
  const shellDefaulted = new Set<string>();        // shell keys read with ${K:-v} / ${K:=v} / ${K:?}: an override point
  const targets = new Map<string, { file: string; line: number; raw: string }[]>(); // host:port -> sites; hits are built only for repeats

  for (const [f, text] of texts) {
    const rawLines = text.split("\n");
    const lines = stripComments(f, text);
    const envFormat = isEnvFormat(f, d);
    for (const h of warnHits(f, text, d, rules)) hits.push(h);  // never push(...many): it overflows the stack
    if (!envFormat && !isHome(f) && !d.registries.has(f)) for (const e of endpoints(lines, rawLines, f)) {
      const a = targets.get(e.target) ?? []; a.push({ file: f, line: e.line, raw: rawLines[e.line - 1] ?? "" }); targets.set(e.target, a);
    }
    const isShell = /\.(sh|bash|zsh)$|(^|\/)(bin|host|ops|scripts?)\/[^/.]+$|\.service$|\.timer$/.test(f) || envFormat;
    const readRes = isShell ? [SH_READ] : /\.py$/.test(f) ? [PY_READ] : [JS_READ];
    const localVars = isShell ? new Set([...text.matchAll(/(?:^|[\s;&|()])([A-Z][A-Z0-9_]{2,})=|\bfor\s+([A-Z][A-Z0-9_]{2,})\s+in\b|\b(?:read|mapfile|readarray|coproc)\s+(?:-\w+\s+)*([A-Z][A-Z0-9_]{2,})/gm)].map((m) => m[1] ?? m[2] ?? m[3])) : new Set<string>();
    const addRead = (k: string) => { if (OS_ENV.test(k)) return; const a = reads.get(k) ?? []; a.push(f); reads.set(k, a); };
    lines.forEach((ln, i) => {
      const line = i + 1;
      const rawLine = rawLines[i] ?? "";
      // declarations
      if (envFormat) {
        const m = /^\s*(?:export\s+)?([A-Z][A-Z0-9_]{2,})=/.exec(rawLine) ?? /^\s*#\s*([A-Z][A-Z0-9_]{2,})=/.exec(rawLine);
        if (m && !declared.has(m[1])) declared.set(m[1], `${f}:${line}`);
      }
      for (const m of ln.matchAll(/^\s*Environment=["']?([A-Z][A-Z0-9_]{2,})=/g)) if (!declared.has(m[1])) { declared.set(m[1], `${f}:${line}`); unitDeclared.add(m[1]); }
      // reads and defaults
      for (const re of readRes) for (const m of ln.matchAll(re)) {
        const after = (n: number) => ln.slice((m.index ?? 0) + m[0].length, (m.index ?? 0) + m[0].length + n);
        if (isShell && localVars.has(m[1]) && !/^:?[-=]/.test(after(2))) continue;
        addRead(m[1]);
        if (isShell) (/^:?[-=?][^}]/.test(after(3)) ? shellDefaulted : shellBare).add(m[1]);
      }
      // loader helpers (required("KEY"), env("KEY")) and compose/YAML interpolation count as reads
      if (!isShell && /\.(ts|tsx|mts|cts|js|mjs|cjs|jsx|py)$/.test(f)) for (const m of ln.matchAll(/["'`]([A-Z][A-Z0-9]*_[A-Z0-9_]{2,})["'`]/g)) quoted.add(m[1]);
      if (/\.(ya?ml|toml)$/.test(f) && !/(^|\/)\.github\//.test(f)) for (const m of ln.matchAll(/\$\{([A-Z][A-Z0-9_]{2,})/g)) addRead(m[1]);
      for (const re of [SH_DEF, JS_DEF, PY_DEF]) for (const m of ln.matchAll(re)) {
        if (OS_ENV.test(m[1])) continue;
        const v = m[2].trim();
        if (!v || /^(""|''|``|\$[A-Za-z_{]|~|"~"|0|1|true|false|"\\u0000")$/.test(v) || v.startsWith("$")) continue;
        const a = defaults.get(m[1]) ?? []; a.push(mkHit("D1c-default-multi-home", "advisory", f, line, rawLine, `${m[1]}=${v}`)); defaults.set(m[1], a);
      }
      // D2: tunable defined outside the config home
      if (!isHome(f)) {
        const m = D2_DEF.exec(ln) ?? (isShell ? SH_TUNABLE.exec(ln) : null);
        if (m) hits.push(mkHit("D2-tunable-outside-home", "advisory", f, line, rawLine, `${m[1]}=${m[2]}`));
      }
    });
  }
  for (const [, defs] of defaults) if (new Set(defs.map((x) => x.file)).size > 1) for (const h of defs) hits.push(h);
  const names = new Set(tracked.map((p) => basename(p).toLowerCase())); // `worker.ex:308` names a file, not a host
  for (const [target, sites] of targets) if (!names.has(target.slice(0, target.lastIndexOf(":"))) && new Set(sites.map((x) => x.file)).size >= 3) for (const s of sites) hits.push(mkHit("D3-repeated-endpoint", "advisory", s.file, s.line, s.raw, target));
  // K: dead and undeclared keys (only meaningful where the repo declares keys at all)
  if (declared.size) {
    for (const [k, at] of declared) {
      const [atFile, atLine] = [at.slice(0, at.lastIndexOf(":")), Number(at.slice(at.lastIndexOf(":") + 1))];
      const readers = (reads.get(k) ?? []).filter((f) => f !== atFile);
      if (!readers.length && !quoted.has(k) && !unitDeclared.has(k) && !OS_ENV.test(k)) hits.push(mkHit("K-declared-unread", "advisory", atFile, atLine, k, k));
    }
    for (const [k, fs] of reads) {
      if (declared.has(k) || fs.some(isHome)) continue;                    // read by the loader = declared there
      const onlyShellBare = shellBare.has(k) && !shellDefaulted.has(k) && fs.every((f) => SHELL_FILE.test(f));
      if (!onlyShellBare) hits.push(mkHit("K-read-undeclared", "advisory", fs[0], 0, `${k} (read in ${new Set(fs).size} file(s))`, k));
    }
  }
  // N: unitless duration key names (declared keys only)
  for (const [k, at] of declared) if (UNITLESS.test(k)) hits.push(mkHit("N-unitless-key", "advisory", at.slice(0, at.lastIndexOf(":")), Number(at.slice(at.lastIndexOf(":") + 1)), k, k));
  return { hits, homes: [...new Set([...d.homes].map((h) => h.replace("\0", "")))], files: scan.length };
}

// A FIFO or device named where a file is expected would block readFileSync forever; refuse it instead.
export function readRegularFile(p: string, what: string): string {
  if (!statSync(p).isFile()) throw new Error(`${what} is not a regular file`);
  return readFileSync(p, "utf8");
}

// ── Directives for one repo, without a full scan (guard and pre-commit) ───────────────────────────
// `index: true` reads the staged content (pre-commit); otherwise the working tree, untracked files
// included (the write-time guard sees files before they are staged). Only files that `check` would
// scan contribute, so a directive quoted in a README does nothing. `exclude` leaves one repo-relative file
// out, so a caller comparing two versions of that file can let each version supply its own directives.
export function repoDirectives(repo: string, opts: { index?: boolean; extraDirectives?: string; timeoutMs?: number; exclude?: string } = {}): Directives {
  const d = emptyDirectives();
  const where = opts.index ? ["--cached"] : ["--untracked"];
  const files = git(repo, ["grep", "-z", "-l", "-I", ...where, "-e", "plumbline:"], [0, 1], opts.timeoutMs).stdout.split("\0").filter(Boolean).filter(scannable).filter((f) => f !== opts.exclude);
  for (const f of files) {
    const text = opts.index ? git(repo, ["show", `:${f}`]).stdout : (() => { const p = join(repo, f); return lstatSync(p).isFile() ? readFileSync(p, "utf8") : ""; })();
    parseDirectives(f, text, d);
  }
  const extra = opts.extraDirectives ?? process.env.PLUMBLINE_EXTRA_DIRECTIVES;
  if (extra) parseDirectives(basename(extra), readRegularFile(extra, "extra directives"), d, externalId(extra));
  return d;
}

// ── Added text in one file (write-time guard): warn-tier rules only ───────────────────────────────
// `text` is the new content (a whole file, or the replacement text of an edit). The file's own
// registry marker counts whether it is in `text` or already in the file (from `directives`).
export function checkAdded(file: string, text: string, opts: { directives?: Directives; hosts?: string[]; registry?: boolean } = {}): Hit[] {
  const clean = (p: string) => normalize(p).replace(/^(\.\/)+/, "");
  file = clean(file);
  if (!scannable(file)) return [];
  const base = opts.directives ?? emptyDirectives();
  const own = parseDirectives(file, text, emptyDirectives());          // a new file can declare itself
  const d: Directives = {
    homes: new Set([...base.homes, ...own.homes]),
    registries: new Set([...base.registries, ...own.registries].map(clean)),
    binds: [...base.binds, ...own.binds],
    installedAs: [...base.installedAs, ...own.installedAs].map((x) => ({ ...x, file: clean(x.file) })),
  };
  return warnHits(file, text, d, lineRules(opts.hosts ?? fleetHosts()), { registry: opts.registry });
}

// ── Staged changes (pre-commit) ───────────────────────────────────────────────────────────────────
// Scans each staged file's full staged content, so comments and strings that open outside the patch
// are understood, then keeps only hits on added lines (from the -U0 hunk headers).
export function checkStaged(repo: string, opts: { extraDirectives?: string; hosts?: string[] } = {}): Hit[] {
  // name-status keeps rename detection, so an unchanged move adds no lines; a rename is diffed against its source.
  const tok = git(repo, ["diff", "--cached", "--name-status", "-z", "-M", "--diff-filter=ACMR"]).stdout.split("\0").filter(Boolean);
  const entries: { file: string; paths: string[] }[] = [];
  for (let i = 0; i < tok.length; ) {
    const status = tok[i++];
    if (status.startsWith("R")) { const [from, to] = [tok[i++], tok[i++]]; entries.push({ file: to, paths: [from, to] }); }
    else { const f = tok[i++]; entries.push({ file: f, paths: [f] }); }
  }
  const wanted = entries.filter((e) => scannable(e.file));
  const d = repoDirectives(repo, { index: true, extraDirectives: opts.extraDirectives }); // first: a bad directives file must fail
  if (!wanted.length) return [];
  const rules = lineRules(opts.hosts ?? fleetHosts());
  return wanted.flatMap(({ file, paths }) => {
    const hunks = git(repo, ["diff", "--cached", "-U0", "-M", "--inter-hunk-context=0", "--no-textconv", "--no-color", "--no-ext-diff", "--", ...paths.map((p) => `:(literal)${p}`)]).stdout;
    const added = new Set<number>();
    for (const m of hunks.matchAll(/^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/gm)) {
      const start = Number(m[1]), count = m[2] === undefined ? 1 : Number(m[2]);
      for (let i = 0; i < count; i++) added.add(start + i);
    }
    if (!added.size) return [];
    const blob = git(repo, ["show", `:${file}`]).stdout;
    if (blob.includes("\u0000")) return [];
    return warnHits(file, blob, d, rules).filter((h) => added.has(h.line));
  });
}
