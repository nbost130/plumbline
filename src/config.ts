// plumbline's own config home: plumbline.json at the repo root says which tools the repo runs and
// where its baseline lives.
//
//   { "tools": ["config-home"], "baseline": "plumbline.baseline.json" }
//
// No file means the defaults below. A file that does not parse or has an unknown key or tool stops
// the run (exit 2), so a typo never turns a check off silently.
import { existsSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";

export const CONFIG_FILE = "plumbline.json";
export const TOOLS = ["config-home"] as const;
export type Tool = (typeof TOOLS)[number];

export interface RepoConfig {
  tools: Tool[];
  baseline?: string;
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
  for (const k of Object.keys(o)) if (!["$schema", "tools", "baseline"].includes(k)) throw new ConfigError(`${source}: unknown key "${k}"`);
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
  return { tools, baseline, source };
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
