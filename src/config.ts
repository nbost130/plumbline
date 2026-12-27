// plumbline's own config home: plumbline.json at the repo root says which tools the repo runs and
// where its baseline lives.
//
//   { "tools": ["config-home"], "baseline": "plumbline.baseline.json",
//     "hosts": { "env": "PLUMBLINE_HOSTS", "required": true } }
//
// `hosts` says where this repo's fleet host names come from, in addition to the standard sources
// (PLUMBLINE_HOSTS, PLUMBLINE_HOSTS_FILE, PLUMBLINE_HOSTS_DIR, ~/.config/plumbline/hosts):
//   names     an inline list, for names that are not private
//   env       the name of an environment variable holding names (comma or whitespace separated), e.g. a CI secret
//   file      one name per line, # comments; `~`, $VAR and ${VAR} expand; a relative path is from the repo root
//   dir       the directory's entry names are host names; expands like `file`
//   required  true: stop (exit 2) when no host names were found, so a CI run without them fails loudly;
//             "ci": the same, but only when $CI is set (not "false" or "0"), so local runs without a host list still pass
// Host names are never printed; the summary line shows only how many were loaded.
//
// No file means the defaults below. A file that does not parse or has an unknown key or tool stops
// the run (exit 2), so a typo never turns a check off silently.
import { existsSync, readFileSync, statSync } from "node:fs";
import { isAbsolute, join } from "node:path";
import { homedir } from "node:os";
import { fleetHosts } from "./engine";

export const CONFIG_FILE = "plumbline.json";
export const TOOLS = ["config-home"] as const;
export type Tool = (typeof TOOLS)[number];

export interface HostsConfig {
  names?: string[];
  env?: string;
  file?: string;
  dir?: string;
  required?: boolean | "ci";
}

export interface RepoConfig {
  tools: Tool[];
  baseline?: string;
  hosts?: HostsConfig;
  /** Path of the file the settings came from; undefined when defaults were used. */
  source?: string;
}

export const DEFAULTS: RepoConfig = { tools: ["config-home"] };

export class ConfigError extends Error {}

export function parseRepoConfig(text: string, source = CONFIG_FILE): RepoConfig {
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch (e) {
    throw new ConfigError(`${source}: not valid JSON (${e instanceof Error ? e.message : e})`);
  }
  if (!v || typeof v !== "object" || Array.isArray(v)) throw new ConfigError(`${source}: must be a JSON object`);
  const o = v as Record<string, unknown>;
  for (const k of Object.keys(o)) if (!["$schema", "tools", "baseline", "hosts"].includes(k)) throw new ConfigError(`${source}: unknown key "${k}"`);
  let tools: Tool[] = [...DEFAULTS.tools];
  if ("tools" in o) {
    const t = o.tools;
    if (!Array.isArray(t) || !t.every((x) => typeof x === "string")) throw new ConfigError(`${source}: "tools" must be an array of tool names`);
    for (const x of t) if (!(TOOLS as readonly string[]).includes(x)) throw new ConfigError(`${source}: unknown tool "${x}" (known: ${TOOLS.join(", ")})`);
    if (new Set(t).size !== t.length) throw new ConfigError(`${source}: "tools" lists a tool twice`);
    tools = t as Tool[];
  }
  let baseline: string | undefined;
  if ("baseline" in o) {
    if (typeof o.baseline !== "string" || !o.baseline.trim()) throw new ConfigError(`${source}: "baseline" must be a non-empty path`);
    baseline = o.baseline;
  }
  const hosts = "hosts" in o ? parseHosts(o.hosts, source) : undefined;
  return { tools, baseline, hosts, source };
}

const HOST_NAME = /^[A-Za-z0-9][A-Za-z0-9-]*$/;
const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

function parseHosts(v: unknown, source: string): HostsConfig {
  if (!v || typeof v !== "object" || Array.isArray(v)) throw new ConfigError(`${source}: "hosts" must be an object`);
  const h: HostsConfig = {};
  for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
    if (k === "names") {
      if (!Array.isArray(x) || !x.every((n) => typeof n === "string" && HOST_NAME.test(n))) throw new ConfigError(`${source}: "hosts.names" must be an array of host names (letters, digits, hyphens)`);
      h.names = x as string[];
    } else if (k === "env") {
      if (typeof x !== "string" || !ENV_NAME.test(x)) throw new ConfigError(`${source}: "hosts.env" must be an environment variable name`);
      h.env = x;
    } else if (k === "file" || k === "dir") {
      if (typeof x !== "string" || !x.trim()) throw new ConfigError(`${source}: "hosts.${k}" must be a non-empty path`);
      h[k] = x;
    } else if (k === "required") {
      if (typeof x !== "boolean" && x !== "ci") throw new ConfigError(`${source}: "hosts.required" must be true, false or "ci"`);
      h.required = x;
    } else throw new ConfigError(`${source}: unknown key "hosts.${k}" (known: names, env, file, dir, required)`);
  }
  return h;
}

/** `~`, $VAR and ${VAR} expanded; a relative result is from `repo`. null when a referenced variable is unset or empty. */
function expandPath(p: string, repo: string, env: NodeJS.ProcessEnv): string | null {
  let missing = false;
  const out = p
    .replace(/^~(?=\/|$)/, env.HOME || homedir())
    .replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)/g, (_m, a: string | undefined, b: string | undefined) => {
      const val = env[(a ?? b) as string];
      if (!val) missing = true;
      return val ?? "";
    });
  if (missing) return null;
  return isAbsolute(out) ? out : join(repo, out);
}

const NOWHERE = { HOME: "/nonexistent", XDG_CONFIG_HOME: "/nonexistent" };

/** The repo's host names: the standard sources plus every source `hosts` names. Throws when `required` finds none. */
export function resolveHosts(cfg: RepoConfig, repo: string, env: NodeJS.ProcessEnv = process.env): string[] {
  const h = cfg.hosts ?? {};
  const inline = [env.PLUMBLINE_HOSTS, h.env ? env[h.env] : undefined, ...(h.names ?? [])].filter(Boolean).join(",");
  const names = new Set(fleetHosts({ ...env, PLUMBLINE_HOSTS: inline }));
  const file = h.file ? expandPath(h.file, repo, env) : null;
  const dir = h.dir ? expandPath(h.dir, repo, env) : null;
  if (file) for (const n of fleetHosts({ ...NOWHERE, PLUMBLINE_HOSTS_FILE: file })) names.add(n);
  if (dir) for (const n of fleetHosts({ ...NOWHERE, PLUMBLINE_HOSTS_DIR: dir })) names.add(n);
  const inCi = !!env.CI && env.CI !== "false" && env.CI !== "0";
  if ((h.required === true || (h.required === "ci" && inCi)) && names.size === 0) {
    const from = [h.env && `$${h.env}`, h.file, h.dir, h.names && "names"].filter(Boolean).join(", ") || "the standard sources";
    throw new ConfigError(`${cfg.source ?? CONFIG_FILE}: hosts.required is set but no host names were found (looked in ${from})`);
  }
  return [...names];
}

/** Reads plumbline.json from the repo root; a relative baseline path resolves against that root. */
export function loadRepoConfig(repo: string): RepoConfig {
  const file = join(repo, CONFIG_FILE);
  if (!existsSync(file)) return { ...DEFAULTS };
  if (!statSync(file).isFile()) throw new ConfigError(`${file} is not a regular file`);
  const c = parseRepoConfig(readFileSync(file, "utf8"), file);
  if (c.baseline && !c.baseline.startsWith("/")) c.baseline = join(repo, c.baseline);
  return c;
}
