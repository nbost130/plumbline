#!/usr/bin/env bun
// plumbline CLI.
//
//   plumbline check [repo] [--tools a,b] [--baseline f] [--write-baseline f] [--json] [--extra-directives f]
//       CI. Scans tracked files (agent-files: every file on disk). Exits 1 when a warn-tier hit is not in the baseline. Advisory lines never fail.
//       --tools runs exactly those tools: the repo's own tool list and baseline are ignored, so a repo nobody
//       has vetted cannot switch the check off or accept its own findings.
//   plumbline staged [repo] [--block] [--extra-directives f]
//       pre-commit. Added lines of staged files, warn-tier rules. Warns and passes unless --block.
//   plumbline added <repo> <file> < text
//       write-time guard. Prints a JSON array of warn-tier hits for the new text of one file.
//
// plumbline.json at the repo root picks the tools and the default baseline (src/config.ts). --baseline wins.
//
// Exit codes: 0 clean (or warn-only staged), 1 new warn-tier hits, 2 usage error or the check could not run.
// Terminal output names rule, file, line and the matched value only; source lines appear only in --json
// and `added` output, which go to local consumers, so a CI log never carries a neighbouring secret.
// Control characters are removed from what is printed: a repo chooses its file names, and one could forge a line.
// Configured fleet host names are private: `check` and `staged` print each one as <host>, case-insensitively,
// in literals and paths alike, because CI log masking covers only a secret's whole value, not one name in it.
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { check, checkAdded, checkStaged, newSinceBaseline, parseBaseline, repoDirectives, isRegistryText, readRegularFile, type Hit } from "./engine";
import { checkAgentFiles } from "./agent-files";
import { loadRepoConfig, parseTools, resolveHosts, ConfigError, type RepoConfig } from "./config";
import pkg from "../package.json" with { type: "json" };

const FIX_HINT =
  "Move the value into the config home (with its default) or a host override file. If this file is a\n" +
  "deliberate table of host values, mark it with a `plumbline: registry` comment.";
const AGENT_HINT = "Read each line above before you work in this repo. If it is yours and expected, accept it in the baseline.";
const USAGE = "usage: plumbline check [repo] [--tools a,b] [--baseline f] [--write-baseline f] [--json] [--extra-directives f] | staged [repo] [--block] [--extra-directives f] | added <repo> <file> < text | --version";
class Usage extends Error {}

function parseArgs(args: string[]) {
  const VALUED = new Set(["--tools", "--baseline", "--write-baseline", "--extra-directives"]);
  const BOOL = new Set(["--json", "--block"]);
  const values = new Map<string, string>();
  const flags = new Set<string>();
  const positional: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (VALUED.has(a)) {
      const v = args[++i];
      if (v === undefined || v.startsWith("--")) throw new Usage(`${a} needs a value`);
      values.set(a, v);
    } else if (BOOL.has(a)) flags.add(a);
    else if (a.startsWith("--")) throw new Usage(`unknown option ${a}`);
    else positional.push(a);
  }
  return { values, flags, positional };
}
/** Repo text without the characters that move the cursor, start a line or cannot be seen. */
const visible = (s: string) => s.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]+/gu, " ");
const where = (h: Hit) => `${visible(h.file)}:${h.line}`;

/** Replaces each configured host name with <host>, case-insensitively, where it is not part of a longer word. */
function hostMasker(hosts: string[]): (s: string) => string {
  const names = [...new Set(hosts.filter(Boolean))].sort((a, b) => b.length - a.length);
  if (!names.length) return (s) => s;
  const re = new RegExp(`(?<![A-Za-z0-9])(?:${names.map((n) => n.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|")})(?![A-Za-z0-9])`, "gi");
  return (s) => s.replace(re, "<host>");
}

// Set once the host names are known; every later line, errors included, goes through it.
let mask: (s: string) => string = (s) => s;

function repoConfig(repo: string, only: string | undefined): RepoConfig {
  if (only === undefined) return loadRepoConfig(repo);
  const tools = parseTools(only.split(","), "--tools");
  // config-home still needs the repo's `hosts` block; agent-files alone reads nothing from plumbline.json.
  return tools.includes("config-home") ? { ...loadRepoConfig(repo), tools, baseline: undefined } : { tools };
}

function main(argv: string[]): number {
  const [cmd, ...rest] = argv;
  if (cmd === "--version" || cmd === "version") { console.log(pkg.version); return 0; }
  const { values, flags, positional } = parseArgs(rest);
  const extraDirectives = values.get("--extra-directives");
  if (extraDirectives && !existsSync(extraDirectives)) throw new Usage("directives file not found (--extra-directives)");

  if (!["check", "staged", "added"].includes(cmd ?? "")) throw new Usage(cmd ? `unknown command ${cmd}` : "missing command");
  const repo = positional[0] ?? ".";
  if (values.has("--tools") && cmd !== "check") throw new Usage("--tools works with check only");
  const cfg = repoConfig(repo, values.get("--tools"));
  const on = cfg.tools.includes("config-home");
  const hosts = on ? resolveHosts(cfg, repo) : [];
  mask = hostMasker(hosts);
  const out = (s: string) => console.log(mask(s));
  const err = (s: string) => console.error(mask(s));
  const name = visible(repo);

  if (cmd === "check") {
    if (!cfg.tools.length) { console.log(`plumbline check: ${name}  no tools enabled in plumbline.json`); return 0; }
    const r = on ? check(repo, { extraDirectives, hosts }) : { hits: [], homes: [], files: 0 };
    const agent = cfg.tools.includes("agent-files") ? checkAgentFiles(repo) : undefined;
    if (agent) r.hits = [...r.hits, ...agent.hits];
    const wb = values.get("--write-baseline");
    if (wb) {
      writeFileSync(wb, JSON.stringify(r.hits.map((h) => h.fp).sort(), null, 1) + "\n");
      out(`plumbline: wrote ${wb} (${r.hits.length} hits)`);
      return 0;
    }
    const base = values.get("--baseline") ?? cfg.baseline;
    if (base && !existsSync(base)) throw new Usage(`baseline file not found (${values.has("--baseline") ? "--baseline" : "plumbline.json \"baseline\""})`);
    const hits = base ? newSinceBaseline(r.hits, parseBaseline(readRegularFile(base, "baseline"))) : r.hits;
    const warn = hits.filter((h) => h.tier === "warn");
    if (flags.has("--json")) {
      // Masked value by value, never over the serialized text, so a name like "1" cannot break the JSON.
      console.log(JSON.stringify({ repo, files: r.files, homes: r.homes, agentFiles: agent?.files, hits }, (_k, v) => (typeof v === "string" ? mask(v) : v), 1));
      return warn.length ? 1 : 0;
    }
    const by = new Map<string, Hit[]>();
    for (const h of hits) { const a = by.get(h.rule); if (a) a.push(h); else by.set(h.rule, [h]); }
    const scope = [...(on ? [`files=${r.files}`, `homes=${visible(r.homes.join(", ")) || "(none)"}`, `hosts=${hosts.length}`] : []), ...(agent ? [`agent-files=${agent.files}`] : [])];
    out(`plumbline check: ${name}  ${scope.join("  ")}${base ? "  (new since baseline)" : ""}`);
    for (const [rule, hs] of [...by].sort()) out(`  ${hs[0].tier.padEnd(8)} ${rule}: ${hs.length}`);
    for (const h of warn) out(`  NEW ${h.rule} ${where(h)}  ${visible(h.literal)}${h.why ? `  (${h.why})` : ""}`);
    if (warn.some((h) => !h.why)) out(FIX_HINT);
    if (warn.some((h) => h.why)) out(AGENT_HINT);
    return warn.length ? 1 : 0;
  }

  if (cmd === "staged") {
    if (!on) return 0;
    const hs = checkStaged(repo, { extraDirectives, hosts });
    for (const h of hs) err(`plumbline: ${h.rule} ${where(h)}: ${visible(h.literal)}`);
    if (hs.length) err(`plumbline: ${hs.length} hard-coded value(s) added.\n${FIX_HINT}`);
    return hs.length && flags.has("--block") ? 1 : 0;
  }

  if (cmd === "added") {
    const file = positional[1];
    if (!positional[0] || !file) throw new Usage("added needs <repo> <file>");
    if (!on) { console.log("[]"); return 0; }
    const d = repoDirectives(repo, { extraDirectives });
    const text = readFileSync(0, "utf8");
    console.log(JSON.stringify(checkAdded(file, text, { directives: d, hosts, registry: d.registries.has(file) || isRegistryText(file, text) })));
    return 0;
  }
  return 0;
}

try {
  const args = process.argv.slice(2);
  if (args[0] === "--from") process.chdir(args.splice(0, 2)[1]); // set by bin/plumbline; everything is loaded by now
  process.exitCode = main(args);
} catch (e) {
  if (e instanceof Usage) console.error(mask(`plumbline: ${visible(e.message)}\n${USAGE}`));
  else if (e instanceof ConfigError) console.error(mask(`plumbline: ${visible(e.message)}`));
  else console.error(mask(visible(e instanceof Error ? e.message : String(e))));
  process.exitCode = 2;
}
