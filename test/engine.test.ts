import { describe, expect, test, afterAll } from "bun:test";
import { chmodSync, mkdtempSync, mkdirSync, statSync, writeFileSync, rmSync, symlinkSync } from "node:fs";
import { join, dirname } from "node:path";
import { tmpdir } from "node:os";
import { spawnSync } from "node:child_process";
import { parseRepoConfig, loadRepoConfig, resolveHosts, ConfigError } from "../src/config";
import { check, checkAdded, checkStaged, fleetHosts, parseDirectives, emptyDirectives, repoDirectives, newSinceBaseline, parseBaseline } from "../src/engine";

const HOSTS = ["skyforge"]; // a made-up fleet host name
const CLI = join(import.meta.dir, "..", "src", "cli.ts");
const dirs: string[] = [];
afterAll(() => { for (const d of dirs) rmSync(d, { recursive: true, force: true }); });
const tmp = (p: string) => { const d = mkdtempSync(join(tmpdir(), p)); dirs.push(d); return d; };
const g = (dir: string, ...a: string[]) => spawnSync("git", ["-C", dir, "-c", "user.email=t@example.com", "-c", "user.name=t", ...a], { encoding: "utf8" });
const write = (dir: string, files: Record<string, string>) => { for (const [f, t] of Object.entries(files)) { mkdirSync(dirname(join(dir, f)), { recursive: true }); writeFileSync(join(dir, f), t); } };
function repo(files: Record<string, string>, opts: { commit?: boolean } = {}): string {
  const dir = tmp("plumbline-test-");
  g(dir, "init", "-q", "-b", "main");
  write(dir, files);
  g(dir, "add", "-A");
  if (opts.commit) g(dir, "commit", "-qm", "init");
  return dir;
}
const rules = (hs: { rule: string }[]) => hs.map((h) => h.rule).sort();
const lits = (hs: { literal: string }[]) => hs.map((h) => h.literal);
const cli = (args: string[], input?: string) => spawnSync("bun", [CLI, ...args], { encoding: "utf8", input, env: { ...process.env, PLUMBLINE_HOSTS: HOSTS.join(","), XDG_CONFIG_HOME: "/nonexistent" } });
const added = (file: string, text: string, d = emptyDirectives()) => checkAdded(file, text, { hosts: HOSTS, directives: d });

describe("H1 home paths", () => {
  test("flags a user's home, any case; placeholders and env reads pass", () => {
    expect(lits(added("src/a.ts", 'const p = "/Users/alice/dev/x";'))).toEqual(["/Users/alice"]);
    expect(lits(added("src/a.ts", 'const p = "/Users/Alice/x";'))).toEqual(["/Users/Alice"]);
    expect(added("src/a.ts", 'const p = "/home/runner/work";')).toEqual([]);
    expect(added("src/a.ts", 'const p = "/Users/Shared/x";')).toEqual([]);
    expect(added("src/a.ts", "const p = `${process.env.HOME}/dev/x`;")).toEqual([]);
  });
  test("lowercase /users/... is an API route, not a home; placeholders pass in any case", () => {
    expect(added("src/a.ts", 'const r = await api.get("/users/me");')).toEqual([]);
    expect(added("src/a.ts", 'const u = `${base}/users/by/username/${name}`;')).toEqual([]);
    expect(added("src/a.ts", 'const p = "/home/Runner/work";')).toEqual([]);
    expect(added("src/a.ts", 'const p = "/Users/YOUR_USER/x";')).toEqual([]);
    expect(lits(added("src/a.ts", 'const p = "/home/alice/x";'))).toEqual(["/home/alice"]);
  });
});

describe("H2 private IPs", () => {
  test("flags private and tailnet IPs, with a URL path too", () => {
    expect(lits(added("src/a.ts", 'const u = "http://100.88.1.2:3003";'))).toEqual(["100.88.1.2"]);
    expect(lits(added("bin/run", "curl http://10.20.0.1/health"))).toEqual(["10.20.0.1"]);
  });
  test("a generic probe address passes and does not hide a real one later on the line", () => {
    expect(added("src/a.ts", 'const probe = "100.100.100.100";')).toEqual([]);
    expect(lits(added("src/a.ts", 'const a = ["10.0.0.1", "10.20.30.40"];'))).toEqual(["10.20.30.40"]);
  });
  test("CIDR ranges and invalid octets pass", () => {
    expect(added("src/a.ts", 'const allow = ["10.20.0.0/16", "192.168.4.0/24"];')).toEqual([]);
    expect(added("src/a.ts", 'const v = "10.999.1.1";')).toEqual([]);
  });
});

describe("H3 fleet hosts", () => {
  test("flags a tailnet name and a configured host as a whole token", () => {
    expect(rules(added("src/a.ts", 'fetch("http://box.tail1234.ts.net/x")'))).toEqual(["H3-fleet-host"]);
    expect(rules(added("src/a.ts", 'run("deploy@skyforge")'))).toEqual(["H3-fleet-host"]);
    expect(rules(added("bin/sync", "ssh -t skyforge uptime"))).toEqual(["H3-fleet-host"]);
  });
  test("a different name that starts with the host passes, and so does an unconfigured host", () => {
    expect(added("src/a.ts", 'run("deploy@skyforge-staging")')).toEqual([]);
    expect(checkAdded("src/a.ts", 'run("deploy@skyforge")', { hosts: [] })).toEqual([]);
  });
  test("a configured host after a doubled slash in a URL path passes; as the authority it is still a hit", () => {
    expect(added("src/a.ts", 'fetch("https://example.com//skyforge")')).toEqual([]);
    expect(added("src/a.ts", 'fetch("https://example.com:8443//skyforge/x")')).toEqual([]);
    expect(added("src/a.ts", 'fetch("https://example.com/a//skyforge")')).toEqual([]);
    expect(rules(added("src/a.ts", 'fetch("https://skyforge/x")'))).toEqual(["H3-fleet-host"]);
    expect(rules(added("src/a.ts", 'fetch("https://skyforge.local:8080/x")'))).toEqual(["H3-fleet-host"]);
    expect(rules(added("src/a.ts", 'const u = "//skyforge/x";'))).toEqual(["H3-fleet-host"]);
  });
});

describe("what is not checked", () => {
  test("comments, tests, docs and env-format files", () => {
    expect(added("src/a.ts", '// was "/Users/alice/x"')).toEqual([]);
    expect(added("src/a.test.ts", 'const p = "/Users/alice/x";')).toEqual([]);
    expect(added("docs/setup.md", "/Users/alice/x")).toEqual([]);
    expect(added("config.env", "BRIDGE_IP=10.20.0.1")).toEqual([]);
  });
  test("a URL inside a multi-line template string is code, not a comment", () => {
    expect(lits(added("src/a.ts", "const t = `\n  see http://10.20.0.9/x\n`;"))).toEqual(["10.20.0.9"]);
  });
});

describe("directives", () => {
  test("every form parses, including a block comment", () => {
    const d = emptyDirectives();
    parseDirectives("a.ts", "// plumbline: home\n", d);
    parseDirectives("loader.ts", "/* plumbline: home config.json */\n", d);
    parseDirectives("known.ts", "// plumbline: registry\n", d);
    parseDirectives("config.env", "# plumbline: bind VERIFY_MODE --verify-mode\n# plumbline: installed-as /etc/app/config.env\n", d);
    expect([...d.homes].sort()).toEqual(["a.ts", "config.json"]);
    expect([...d.registries]).toEqual(["known.ts"]);
    expect(d.binds).toEqual([{ key: "VERIFY_MODE", flag: "--verify-mode", at: "config.env" }]);
    expect(d.installedAs).toEqual([{ path: "/etc/app/config.env", file: "config.env" }]);
  });
  test("prose that explains a directive, or a directive inside a string, is not one", () => {
    const d = emptyDirectives();
    parseDirectives("e.ts", "//   plumbline: registry   a table of host values\n//   plumbline: home [path]   a home\n", d);
    parseDirectives("t.ts", "const doc = `\n// plumbline: registry\n`;\n", d);
    parseDirectives("s.ts", "// plumbline: registry */\n", d);
    expect(d.registries.size + d.homes.size).toBe(0);
    expect(lits(added("t.ts", 'const doc = `\n// plumbline: registry\n`;\nconst ip = "10.20.0.1";'))).toEqual(["10.20.0.1"]);
  });
  test("a registry may hold host values, whether the marker is in the new text or already in the file", () => {
    expect(added("fleet/known.ts", '// plumbline: registry\nexport const h = "10.20.0.1";')).toEqual([]);
    const d = emptyDirectives(); d.registries.add("fleet/known.ts");
    expect(added("fleet/known.ts", 'export const h2 = "10.20.0.2";', d)).toEqual([]);
  });
  test("repoDirectives attributes each directive to its file, and ignores docs", () => {
    const dir = repo({ "config.env": "# plumbline: installed-as /etc/app/config.env\n", "README.md": "# plumbline: bind K --kflag\n" });
    const d = repoDirectives(dir);
    expect(d.installedAs).toEqual([{ path: "/etc/app/config.env", file: "config.env" }]);
    expect(d.binds).toEqual([]);
  });
  test("an installed-as file is exempt in every mode", () => {
    const dir = repo({ "host/app.conf": "# plumbline: installed-as /etc/app/app.conf\nBRIDGE=10.20.0.1\n" });
    const d = repoDirectives(dir);
    expect(checkAdded("host/app.conf", "BRIDGE=10.20.0.1", { hosts: HOSTS, directives: d })).toEqual([]);
    expect(checkStaged(dir, { hosts: HOSTS })).toEqual([]);
    expect(check(dir, { hosts: HOSTS }).hits.filter((h) => h.tier === "warn")).toEqual([]);
  });
});

describe("D1a bound flags", () => {
  const d = parseDirectives("config.env", "# plumbline: bind VERIFY_MODE --verify-mode\n# plumbline: bind BIND_IP --ip\n", emptyDirectives());
  test("the trigger case flags a literal in a unit and passes the $VAR forms", () => {
    expect(rules(added("systemd/agent.service", "ExecStart=/usr/bin/agent start --verify-mode warn", d))).toEqual(["D1a-bound-flag-literal"]);
    expect(added("systemd/agent.service", "ExecStart=/usr/bin/agent start --verify-mode ${VERIFY_MODE}", d)).toEqual([]);
    expect(added("bin/slot", 'exec agent --verify-mode "$6"', d)).toEqual([]);
    expect(added("systemd/agent.service", "ExecStart=/usr/bin/agent start --verify-mode warn")).toEqual([]); // no bind
  });
  test("uppercase, tab, =, a short flag and argument arrays are all literals", () => {
    for (const t of ["agent --verify-mode WARN", "agent --verify-mode\twarn", "agent --verify-mode=warn", "agent --ip 0.0.0.0", 'spawn("agent", ["--verify-mode", "warn"])'])
      expect([t, rules(added("src/run.ts", t, d))]).toEqual([t, ["D1a-bound-flag-literal"]]);
  });
  test("a flag inside one quoted string is a pattern being matched, not a value being passed", () => {
    expect(added("ops/apply.sh", "pgrep -af agent | grep -Fq -- '--verify-mode warn'", d)).toEqual([]);
    expect(rules(added("ops/apply.sh", "sh -c 'exec agent --verify-mode warn'", d))).toEqual(["D1a-bound-flag-literal"]);
  });
});

describe("repo check", () => {
  const files = {
    "src/config.ts": 'export const redisHost = process.env.REDIS_HOST ?? "localhost";\n',
    "src/worker.ts": 'const host = process.env.REDIS_HOST ?? "localhost";\nconst url = "http://100.88.1.2:3003";\nconst SYNC_TIMEOUT = 30000;\n',
    "src/other.ts": 'const h = process.env.REDIS_HOST ?? "localhost";\nconst k = process.env.UNDECLARED_KEY;\n',
    ".env.example": "REDIS_HOST=localhost\nDEAD_KEY=1\nPOLL_INTERVAL=5\n",
    "src/worker.test.ts": 'const p = "/Users/alice/x";\n',
  };
  test("finds each rule in the right tier", () => {
    const got = rules(check(repo(files), { hosts: HOSTS }).hits);
    expect(got.filter((x) => x === "D1c-default-multi-home").length).toBe(3); // every site of the repeated default, the home included
    for (const r of ["H2-private-ip", "D2-tunable-outside-home", "K-declared-unread", "K-read-undeclared", "N-unitless-key"]) expect(got).toContain(r);
    expect(got).not.toContain("H1-home-path"); // only in a test file
  });
  test("a large source file is scanned; a symlink out of the repo is not followed", () => {
    const outside = tmp("plumbline-outside-");
    writeFileSync(join(outside, "secret.ts"), 'const marker = "10.20.0.77";\n');
    const dir = repo({ "src/big.ts": "x;\n".repeat(200_000) + 'const ip = "10.20.0.5";\n' });
    symlinkSync(join(outside, "secret.ts"), join(dir, "src/link.ts"));
    g(dir, "add", "src/link.ts");
    expect(lits(check(dir, { hosts: HOSTS }).hits)).toEqual(["10.20.0.5"]);
  });
  test("a directory that is not a repo is an error, not a clean result", () => {
    expect(() => check(tmp("plumbline-norepo-"), { hosts: HOSTS })).toThrow();
  });
});

describe("baseline", () => {
  test("a second identical copy of a baselined line is new", () => {
    const dir = repo({ "src/a.ts": 'const ip = "10.20.0.1";\n' });
    const base = check(dir, { hosts: HOSTS }).hits.map((h) => h.fp);
    write(dir, { "src/a.ts": 'const ip = "10.20.0.1";\nconst ip = "10.20.0.1";\n' });
    expect(newSinceBaseline(check(dir, { hosts: HOSTS }).hits, base).length).toBe(1);
  });
  test("a change past character 150 of a long line is new", () => {
    const pad = "x".repeat(200);
    const dir = repo({ "src/b.ts": `const ip = "10.20.0.1"; const note = "${pad}";\n` });
    const base = check(dir, { hosts: HOSTS }).hits.map((h) => h.fp);
    write(dir, { "src/b.ts": `const ip = "10.20.0.1"; const note = "${pad}y";\n` });
    expect(newSinceBaseline(check(dir, { hosts: HOSTS }).hits, base).length).toBe(1);
  });
  test("a malformed baseline is rejected", () => {
    expect(() => parseBaseline('"not-an-array"')).toThrow(/array of fingerprint/);
    expect(() => parseBaseline('["x"]')).toThrow(/array of fingerprint/);
  });
});

describe("staged", () => {
  test("only added lines, with their real line numbers", () => {
    const dir = repo({ "src/a.ts": 'const old = "/Users/alice/x";\n\n\n\n\nconst y = 1;\n' }, { commit: true });
    write(dir, { "src/a.ts": 'const old = "/Users/alice/x";\n\n\n\n\nconst y = 1;\nconst ip = "192.168.7.20";\n' });
    g(dir, "add", "src/a.ts");
    expect(checkStaged(dir, { hosts: HOSTS }).map((h) => [h.rule, h.line])).toEqual([["H2-private-ip", 7]]);
  });
  test("an example added inside an existing block comment passes", () => {
    const dir = repo({ "src/a.ts": "/*\n * examples:\n */\nconst y = 1;\n" }, { commit: true });
    write(dir, { "src/a.ts": "/*\n * examples:\n * 10.20.0.1\n */\nconst y = 1;\n" });
    g(dir, "add", "src/a.ts");
    expect(checkStaged(dir, { hosts: HOSTS })).toEqual([]);
  });
  test("first commit, spaces, non-ASCII names and diff.noprefix all work", () => {
    const dir = repo({ "src/my file.ts": 'const a = "10.20.0.1";\n', "src/café.ts": 'const b = "10.20.0.2";\n' });
    g(dir, "config", "diff.noprefix", "true");
    expect(lits(checkStaged(dir, { hosts: HOSTS })).sort()).toEqual(["10.20.0.1", "10.20.0.2"]);
    expect(lits(check(dir, { hosts: HOSTS }).hits).sort()).toEqual(["10.20.0.1", "10.20.0.2"]);
  });
  test("directives come from the index: a staged bind counts, an untracked one does not", () => {
    const dir = repo({ "config.env": "# plumbline: bind VERIFY_MODE --verify-mode\n" }, { commit: true });
    write(dir, { "bin/run": "agent --verify-mode warn\nagent --other x\n", "notes.sh": "# plumbline: bind OTHER --other\n" });
    g(dir, "add", "bin/run");
    writeFileSync(join(dir, "config.env"), "\n"); // removed from the working tree only
    expect(lits(checkStaged(dir, { hosts: HOSTS }))).toEqual(["--verify-mode warn (bound to VERIFY_MODE)"]);
  });
});

describe("CLI", () => {
  test("staged and added fail (exit 2) outside a repo instead of passing", () => {
    const nowhere = join(tmp("plumbline-cli-"), "missing");
    expect(cli(["staged", nowhere, "--block"]).status).toBe(2);
    expect(cli(["added", nowhere, "src/a.ts"], "const x = 1;").status).toBe(2);
  });
  test("a missing option value is a usage error", () => {
    const dir = repo({ "src/a.ts": "const x = 1;\n" });
    expect(cli(["check", dir, "--baseline"]).status).toBe(2);
  });
  test("terminal output carries no source line", () => {
    const dir = repo({ "src/a.ts": 'const t = "Bearer abc"; const ip = "10.20.0.1";\n' });
    const r = cli(["staged", dir]);
    expect(r.status).toBe(0);
    expect(r.stderr).toContain("10.20.0.1");
    expect(r.stderr).not.toContain("Bearer");
    expect(cli(["staged", dir, "--block"]).status).toBe(1);
  });
});

describe("fleet hosts come from configuration", () => {
  test("env list, hosts file and hosts dir merge; bad names are dropped", () => {
    const d = tmp("plumbline-hosts-");
    writeFileSync(join(d, "hosts"), "alpha\n# comment\nbeta # trailing\n");
    mkdirSync(join(d, "dir", "gamma"), { recursive: true });
    const env = { HOME: d, XDG_CONFIG_HOME: join(d, "none"), PLUMBLINE_HOSTS: "delta, bad.name", PLUMBLINE_HOSTS_FILE: join(d, "hosts"), PLUMBLINE_HOSTS_DIR: join(d, "dir") };
    expect(fleetHosts(env).sort()).toEqual(["alpha", "beta", "delta", "gamma"]);
  });
});

describe("closure review round 2", () => {
  test("a tracked file under a parent directory that links out of the repo is not read", () => {
    const outside = tmp("plumbline-outside-dir-");
    writeFileSync(join(outside, "x.ts"), 'const m = "10.20.0.88";\n');
    const dir = repo({ "lib/x.ts": "const ok = 1;\n" }, { commit: true });
    rmSync(join(dir, "lib"), { recursive: true });
    symlinkSync(outside, join(dir, "lib"));
    expect(check(dir, { hosts: HOSTS }).hits.filter((h) => h.tier === "warn")).toEqual([]);
  });
  test("added: ./ paths match the registry, and a new file can declare itself installed-as", () => {
    const d = emptyDirectives(); d.registries.add("fleet/known.ts");
    expect(checkAdded("./fleet/known.ts", 'const h = "10.20.0.2";', { hosts: HOSTS, directives: d })).toEqual([]);
    expect(checkAdded("host/new.conf", "# plumbline: installed-as /etc/app/new.conf\nBRIDGE=10.20.0.1", { hosts: HOSTS })).toEqual([]);
  });
  test("nested templates: a registry-looking line inside one is not a directive, and a URL inside one is code", () => {
    const nested = "const t = `outer ${ `\n// plumbline: registry\n` } end`;\nconst ip = \"10.20.0.3\";";
    expect(lits(added("src/n.ts", nested))).toEqual(["10.20.0.3"]);
    const url = "const t = `a\n${ `see http://10.20.0.4/x` }\n`;";
    expect(lits(added("src/u.ts", url))).toEqual(["10.20.0.4"]);
  });
  test("an IP after // is a host even when a numeric path follows; a bare CIDR still passes", () => {
    expect(lits(added("src/a.ts", 'fetch("http://10.20.0.66/24")'))).toEqual(["10.20.0.66"]);
    expect(added("src/a.ts", 'const net = "10.20.0.0/24";')).toEqual([]);
  });
  test("staged: an unchanged rename adds nothing; merged hunks and text converters do not shift lines", () => {
    const dir = repo({ "src/a.ts": 'const x = 1;\nconst ip = "10.20.0.1";\nconst y = 2;\n' }, { commit: true });
    g(dir, "mv", "src/a.ts", "src/b.ts");
    expect(checkStaged(dir, { hosts: HOSTS })).toEqual([]);
    g(dir, "commit", "-qm", "mv");
    g(dir, "config", "diff.interHunkContext", "1");
    write(dir, { "src/b.ts": 'const x = 10;\nconst ip = "10.20.0.1";\nconst y = 20;\n' });
    g(dir, "add", "src/b.ts");
    expect(checkStaged(dir, { hosts: HOSTS })).toEqual([]);
    g(dir, "commit", "-qm", "edit");
    write(dir, { ".gitattributes": "*.ts diff=hdr\n" }); g(dir, "add", ".gitattributes"); g(dir, "commit", "-qm", "attr");
    g(dir, "config", "diff.hdr.textconv", "sh -c 'echo HEADER; cat \"$0\"'");
    write(dir, { "src/b.ts": 'const z = "10.20.0.9";\nconst x = 10;\nconst ip = "10.20.0.1";\nconst y = 20;\n' });
    g(dir, "add", "src/b.ts");
    expect(checkStaged(dir, { hosts: HOSTS }).map((h) => [h.literal, h.line])).toEqual([["10.20.0.9", 1]]);
  });
  test("an external directives file never exempts a repo file of the same name", () => {
    const ext = join(tmp("plumbline-ext-"), "a.ts");
    writeFileSync(ext, "// plumbline: registry\n");
    const dir = repo({ "a.ts": 'const ip = "10.20.0.1";\n' });
    expect(lits(check(dir, { hosts: HOSTS, extraDirectives: ext }).hits)).toEqual(["10.20.0.1"]);
    expect(lits(checkStaged(dir, { hosts: HOSTS, extraDirectives: ext }))).toEqual(["10.20.0.1"]);
  });
  test("a baseline written for a filename with a line break loads again", () => {
    const dir = repo({ "src/odd\nname.ts": 'const ip = "10.20.0.1";\n' });
    const base = join(tmp("plumbline-base-"), "b.json");
    expect(cli(["check", dir, "--write-baseline", base]).status).toBe(0);
    expect(cli(["check", dir, "--baseline", base]).status).toBe(0);
  });
  test("a bound flag inside any quoted grep pattern is a search, not a value; sh -c still counts", () => {
    const d = parseDirectives("config.env", "# plumbline: bind LEVEL --level\n", emptyDirectives());
    expect(added("ops/check.sh", "pgrep -af agent | grep -Fq -- 'prefix --level WARN'", d)).toEqual([]);
    expect(rules(added("ops/run.sh", "sh -c 'agent --level WARN'", d))).toEqual(["D1a-bound-flag-literal"]);
    expect(rules(added("ops/run.sh", "grep -q x log && agent --level WARN", d))).toEqual(["D1a-bound-flag-literal"]);
  });
});

describe("plumbline.json", () => {
  test("no file: config-home runs, no baseline", () => {
    expect(loadRepoConfig(tmp("plumbline-cfg-"))).toEqual({ tools: ["config-home"] });
  });
  test("parses tools and baseline; a relative baseline resolves against the repo", () => {
    const d = tmp("plumbline-cfg-");
    writeFileSync(join(d, "plumbline.json"), '{"tools":["config-home"],"baseline":"b.json"}');
    const c = loadRepoConfig(d);
    expect(c.tools).toEqual(["config-home"]);
    expect(c.baseline).toBe(join(d, "b.json"));
  });
  test("a typo stops the run instead of turning a check off", () => {
    expect(() => parseRepoConfig("{")).toThrow(/not valid JSON/);
    expect(() => parseRepoConfig("[]")).toThrow(/JSON object/);
    expect(() => parseRepoConfig('{"tool":["config-home"]}')).toThrow(/has an unknown key \(known/);
    expect(() => parseRepoConfig('{"tools":["confighome"]}')).toThrow(/has an unknown tool/);
    expect(() => parseRepoConfig('{"tools":"config-home"}')).toThrow(/array/);
    expect(() => parseRepoConfig('{"tools":["config-home","config-home"]}')).toThrow(/twice/);
    expect(() => parseRepoConfig('{"baseline":""}')).toThrow(/non-empty/);
  });
  test("CLI: bad config exits 2 in every mode", () => {
    const dir = repo({ "plumbline.json": '{"tools":["nope"]}', "a.ts": 'const ip = "10.20.0.1";' });
    for (const args of [["check", dir], ["staged", dir], ["added", dir, "a.ts"]]) {
      const r = cli(args, "x");
      expect(r.status).toBe(2);
      expect(r.stderr).toContain('has an unknown tool');
    }
  });
  test("CLI: the baseline named in plumbline.json is used, and --baseline wins", () => {
    const dir = repo({ "a.ts": 'const ip = "10.20.0.1";' }, { commit: true });
    expect(cli(["check", dir]).status).toBe(1);
    expect(cli(["check", dir, "--write-baseline", join(dir, "plumbline.baseline.json")]).status).toBe(0);
    writeFileSync(join(dir, "plumbline.json"), '{"baseline":"plumbline.baseline.json"}');
    expect(cli(["check", dir]).status).toBe(0);
    writeFileSync(join(dir, "empty.json"), "[]\n");
    expect(cli(["check", dir, "--baseline", join(dir, "empty.json")]).status).toBe(1);
    writeFileSync(join(dir, "plumbline.json"), '{"baseline":"missing.json"}');
    expect(cli(["check", dir]).status).toBe(2);
  });
  test("CLI: with config-home turned off, every mode passes quietly", () => {
    const dir = repo({ "plumbline.json": '{"tools":[]}', "a.ts": 'const ip = "10.20.0.1";' }, { commit: true });
    expect(cli(["check", dir]).status).toBe(0);
    write(dir, { "b.ts": 'const ip = "10.20.0.2";' });
    g(dir, "add", "b.ts");
    expect(cli(["staged", dir, "--block"]).status).toBe(0);
    const r = cli(["added", dir, "c.ts"], 'const ip = "10.20.0.3";');
    expect(r.status).toBe(0);
    expect(JSON.parse(r.stdout)).toEqual([]);
  });
});

describe("write-time guard support (v0.1.3)", () => {
  test("a bind declared in the added text applies to that same text", () => {
    const text = "# plumbline: bind VERIFY_MODE --verify-mode\nagent --verify-mode warn\n";
    expect(rules(added("bin/run.sh", text))).toEqual(["D1a-bound-flag-literal"]);
  });
  test("repoDirectives honours a timeout and throws instead of stalling", () => {
    const dir = repo({ "a.ts": "// plumbline: registry\n" });
    expect(repoDirectives(dir).registries.has("a.ts")).toBe(true);
    expect(() => repoDirectives(dir, { timeoutMs: 1 })).toThrow();
  });
});

describe("write-time guard support (v0.1.4)", () => {
  const fifo = (dir: string, name: string) => { const p = join(dir, name); expect(spawnSync("mkfifo", [p]).status).toBe(0); return p; };
  test("an extra-directives path that is a FIFO throws instead of blocking", () => {
    const dir = repo({ "a.ts": "// plumbline: registry\n" });
    const p = fifo(tmp("pl-fifo-"), "extra");
    expect(() => repoDirectives(dir, { extraDirectives: p })).toThrow(/not a regular file/);
  });
  test("a plumbline.json that is a FIFO is a ConfigError, not a hang", () => {
    const dir = tmp("pl-cfg-fifo-");
    fifo(dir, "plumbline.json");
    expect(() => loadRepoConfig(dir)).toThrow(ConfigError);
  });
  test("a D1a hit carries the raw value", () => {
    const text = "# plumbline: bind VERIFY_MODE --verify-mode\nagent --verify-mode warn\n";
    expect(added("bin/run.sh", text).map((h) => h.value)).toEqual(["warn"]);
  });
  test("repoDirectives can leave one file out", () => {
    const dir = repo({ "a.ts": "// plumbline: registry\n", "b.ts": "// plumbline: registry\n" });
    const d = repoDirectives(dir, { exclude: "a.ts" });
    expect([...d.registries].sort()).toEqual(["b.ts"]);
  });
});


describe("plumbline.json hosts (v0.1.5)", () => {
  const bare = (args: string[], env: Record<string, string> = {}) =>
    spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", env: { PATH: process.env.PATH ?? "", HOME: "/nonexistent", XDG_CONFIG_HOME: "/nonexistent", ...env } });
  const sshRepo = (cfg: object) => repo({ "plumbline.json": JSON.stringify(cfg), "deploy.sh": "ssh skyforge uptime\n" }, { commit: true });
  test("validates the hosts block", () => {
    expect(parseRepoConfig('{"hosts":{"env":"CI_HOSTS","file":"~/h","dir":"$D/hosts","names":["a-1"],"required":true}}').hosts).toEqual({ env: "CI_HOSTS", file: "~/h", dir: "$D/hosts", names: ["a-1"], required: true });
    expect(() => parseRepoConfig('{"hosts":[]}')).toThrow(/must be an object/);
    expect(() => parseRepoConfig('{"hosts":{"envv":"X"}}')).toThrow(/"hosts" has an unknown key/);
    expect(() => parseRepoConfig('{"hosts":{"env":"not a name"}}')).toThrow(/environment variable name/);
    expect(() => parseRepoConfig('{"hosts":{"names":["bad name"]}}')).toThrow(/host names/);
    expect(() => parseRepoConfig('{"hosts":{"required":"yes"}}')).toThrow(/true, false or "ci"/);
    expect(parseRepoConfig('{"hosts":{"required":"ci"}}').hosts).toEqual({ required: "ci" });
  });
  test("env: a named variable supplies the names (the CI-secret case)", () => {
    const dir = sshRepo({ hosts: { env: "CI_FLEET" } });
    expect(bare(["check", dir]).status).toBe(0);
    const r = bare(["check", dir], { CI_FLEET: "skyforge, other" });
    expect(r.status).toBe(1);
    expect(r.stdout).toContain("hosts=2");
    expect(r.stdout).toContain("H3-fleet-host");
  });
  test("file and dir expand ~ and $VAR; a relative path is from the repo root", () => {
    const home = tmp("pl-home-");
    writeFileSync(join(home, "fleet"), "# fleet\nskyforge\n");
    expect(bare(["check", sshRepo({ hosts: { file: "~/fleet" } })], { HOME: home }).status).toBe(1);
    const hd = tmp("pl-hostsdir-");
    mkdirSync(join(hd, "skyforge"));
    expect(bare(["check", sshRepo({ hosts: { dir: "${FLEET_DIR}" } })], { FLEET_DIR: hd }).status).toBe(1);
    expect(bare(["check", sshRepo({ hosts: { dir: "${FLEET_DIR}" } })]).status).toBe(0); // unset variable: source skipped
    const rel = repo({ "plumbline.json": '{"hosts":{"file":"ops/hosts"}}', "ops/hosts": "skyforge\n", "deploy.sh": "ssh skyforge uptime\n" }, { commit: true });
    expect(bare(["check", rel]).status).toBe(1);
  });
  test("names: an inline list for names that are not private", () =>
    expect(bare(["check", sshRepo({ hosts: { names: ["skyforge"] } })]).status).toBe(1));
  test("required: no names found stops the run (exit 2) without printing names", () => {
    const dir = sshRepo({ hosts: { env: "CI_FLEET", required: true } });
    const r = bare(["check", dir]);
    expect(r.status).toBe(2);
    expect(r.stderr).toContain("hosts.required is set but no host names were found (looked in $CI_FLEET)");
    const ok = bare(["check", dir], { CI_FLEET: "skyforge" });
    expect(ok.status).toBe(1);
    expect(ok.stdout + ok.stderr).not.toContain("hosts: skyforge");
  });
  test('required "ci": stops only when $CI is set (not "false" or "0")', () => {
    const dir = sshRepo({ hosts: { env: "CI_FLEET", required: "ci" } });
    expect(bare(["check", dir]).status).toBe(0);
    expect(bare(["check", dir], { CI: "false" }).status).toBe(0);
    expect(bare(["check", dir], { CI: "0" }).status).toBe(0);
    const ci = bare(["check", dir], { CI: "true" });
    expect(ci.status).toBe(2);
    expect(ci.stderr).toContain("hosts.required is set but no host names were found");
    expect(bare(["check", dir], { CI: "true", CI_FLEET: "skyforge" }).status).toBe(1);
    const staged = repo({ "plumbline.json": '{"hosts":{"env":"CI_FLEET","required":"ci"}}', "a.sh": "true\n" }, { commit: true });
    writeFileSync(join(staged, "a.sh"), "true\necho ok\n");
    spawnSync("git", ["-C", staged, "add", "a.sh"]);
    expect(bare(["staged", staged, "--block"]).status).toBe(0);
    expect(bare(["staged", staged, "--block"], { CI: "1" }).status).toBe(2);
  });
  test("table: the keys of a TOML or JSON table are the names", () => {
    const home = tmp("pl-reg-");
    writeFileSync(join(home, "fleet.toml"), '[fleet]\nname = "x"\n[hosts.skyforge]\nssh = "a"\n[hosts.other]\nssh = "b"\n');
    writeFileSync(join(home, "fleet.json"), '{"fleet":{"hosts":{"skyforge":{}}}}');
    const r = bare(["check", sshRepo({ hosts: { file: "~/fleet.toml", table: "hosts" } })], { HOME: home });
    expect(r.status).toBe(1);
    expect(r.stdout).toContain("hosts=2");
    expect(bare(["check", sshRepo({ hosts: { file: "~/fleet.json", table: "fleet.hosts" } })], { HOME: home }).status).toBe(1);
    expect(bare(["check", sshRepo({ hosts: { file: "~/missing.toml", table: "hosts" } })], { HOME: home }).status).toBe(0); // no file: no names
    const bad = bare(["check", sshRepo({ hosts: { file: "~/fleet.toml", table: "nodes" } })], { HOME: home });
    expect(bad.status).toBe(2);
    expect(bad.stderr).toContain('has no table at the configured hosts.table');
    expect(() => parseRepoConfig('{"hosts":{"table":"hosts"}}')).toThrow(/needs "hosts.file"/);
    expect(() => parseRepoConfig('{"hosts":{"file":"h.txt","table":"hosts"}}')).toThrow(/\.toml or \.json/);
    expect(() => parseRepoConfig('{"hosts":{"file":"h.toml","table":"a..b"}}')).toThrow(/dotted path/);
  });
  test("user config: each user points at their own host list", () => {
    const home = tmp("pl-user-");
    mkdirSync(join(home, ".config", "plumbline"), { recursive: true });
    mkdirSync(join(home, "reg"));
    writeFileSync(join(home, "reg", "fleet.toml"), "[hosts.skyforge]\n");
    writeFileSync(join(home, ".config", "plumbline", "config.json"), JSON.stringify({ hosts: { file: "~/reg/fleet.toml", table: "hosts" } }));
    const dir = sshRepo({ hosts: { required: "ci" } });
    const r = bare(["check", dir], { HOME: home, XDG_CONFIG_HOME: "", CI: "true" });
    expect(r.status).toBe(1);
    expect(r.stdout).toContain("hosts=1");
    expect(r.stdout + r.stderr).not.toMatch(/skyforge/i);
    // XDG_CONFIG_HOME moves the default file; PLUMBLINE_CONFIG names one directly, relative paths from its directory.
    mkdirSync(join(home, "xdg", "plumbline"), { recursive: true });
    writeFileSync(join(home, "xdg", "plumbline", "config.json"), JSON.stringify({ hosts: { file: "~/reg/fleet.toml", table: "hosts" } }));
    expect(bare(["check", dir], { HOME: home, XDG_CONFIG_HOME: join(home, "xdg") }).status).toBe(1);
    expect(bare(["check", dir], { HOME: home, XDG_CONFIG_HOME: join(home, "empty") }).status).toBe(0);
    writeFileSync(join(home, "reg", "plumbline.json"), JSON.stringify({ hosts: { file: "fleet.toml", table: "hosts" } }));
    expect(bare(["check", dir], { PLUMBLINE_CONFIG: join(home, "reg", "plumbline.json") }).status).toBe(1);
    const missing = bare(["check", dir], { PLUMBLINE_CONFIG: join(home, "nope.json") });
    expect(missing.status).toBe(2);
    expect(missing.stderr).toContain("does not exist");
    writeFileSync(join(home, "reg", "bad.json"), JSON.stringify({ hosts: { required: true } }));
    expect(bare(["check", dir], { PLUMBLINE_CONFIG: join(home, "reg", "bad.json") }).stderr).toContain("belongs in the repo");
    writeFileSync(join(home, "reg", "typo.json"), JSON.stringify({ host: {} }));
    expect(bare(["check", dir], { PLUMBLINE_CONFIG: join(home, "reg", "typo.json") }).status).toBe(2);
    expect(spawnSync("mkfifo", [join(home, "reg", "fifo.json")]).status).toBe(0);
    const fifo = spawnSync(process.execPath, [CLI, "check", dir], { encoding: "utf8", timeout: 10000, env: { PATH: process.env.PATH ?? "", HOME: "/nonexistent", PLUMBLINE_CONFIG: join(home, "reg", "fifo.json") } });
    expect(fifo.status).toBe(2);
  });
  test("config errors never quote a private name", () => {
    const home = tmp("pl-leak-");
    const dir = sshRepo({});
    writeFileSync(join(home, "dup.toml"), "[hosts.skyforge]\n[hosts.skyforge]\n");
    writeFileSync(join(home, "dup.json"), JSON.stringify({ hosts: { file: join(home, "dup.toml"), table: "hosts" } }));
    writeFileSync(join(home, "badjson.json"), '{"hosts": {"names": [skyforge]}}');
    writeFileSync(join(home, "key.json"), JSON.stringify({ hosts: { skyforge: 1 } }));
    writeFileSync(join(home, "top.json"), JSON.stringify({ skyforge: 1 }));
    for (const f of ["dup.json", "badjson.json", "key.json", "top.json"]) {
      const r = bare(["check", dir], { PLUMBLINE_CONFIG: join(home, f) });
      expect(r.status).toBe(2);
      expect(r.stdout + r.stderr).not.toMatch(/skyforge/i);
    }
  });
  test("config errors never print a path either (a path can hold a host name)", () => {
    const home = tmp("pl-path-");
    mkdirSync(join(home, "skyforge"));
    writeFileSync(join(home, "skyforge", "fleet.toml"), "[hosts\n");
    writeFileSync(join(home, "skyforge", "bad.json"), "{");
    writeFileSync(join(home, "skyforge", "user.json"), JSON.stringify({ hosts: { file: "fleet.toml", table: "hosts" } }));
    const cases: [object, Record<string, string>][] = [
      [{ hosts: { file: join(home, "skyforge", "fleet.toml"), table: "hosts" } }, {}],
      [{}, { PLUMBLINE_CONFIG: join(home, "skyforge", "user.json") }],
      [{}, { PLUMBLINE_CONFIG: join(home, "skyforge", "bad.json") }],
      [{}, { PLUMBLINE_CONFIG: join(home, "skyforge", "missing.json") }],
      [{}, { PLUMBLINE_CONFIG: join(home, "skyforge") }],
    ];
    for (const [cfg, env] of cases) {
      const r = bare(["check", sshRepo(cfg)], env);
      expect(r.status).toBe(2);
      expect(r.stdout + r.stderr).not.toMatch(/skyforge/i);
    }
  });
  test("table: a variable may name the whole registry path; the suffix is checked once expanded", () => {
    const home = tmp("pl-var-");
    writeFileSync(join(home, "fleet.toml"), "[hosts.skyforge]\n");
    writeFileSync(join(home, "fleet.txt"), "skyforge\n");
    const dir = sshRepo({ hosts: { file: "$FLEET_FILE", table: "hosts" } });
    expect(bare(["check", dir], { FLEET_FILE: join(home, "fleet.toml") }).status).toBe(1);
    expect(bare(["check", dir]).status).toBe(0); // unset variable: source skipped
    const txt = bare(["check", dir], { FLEET_FILE: join(home, "fleet.txt") });
    expect(txt.status).toBe(2);
    expect(txt.stderr).toContain(".toml or .json");
  });
  test("table: only an own, plain table counts", () => {
    const home = tmp("pl-own-");
    writeFileSync(join(home, "empty.json"), "{}");
    writeFileSync(join(home, "date.toml"), "hosts = 2021-08-08\n");
    for (const [file, table] of [["empty.json", "__proto__"], ["empty.json", "constructor"], ["date.toml", "hosts"]]) {
      const r = bare(["check", sshRepo({ hosts: { file: join(home, file), table } })]);
      expect(r.status).toBe(2);
      expect(r.stderr).toContain("has no table");
    }
  });
  test("an existing file that cannot be read is an error, not an empty list", () => {
    const home = tmp("pl-acl-");
    mkdirSync(join(home, "locked"));
    writeFileSync(join(home, "locked", "fleet.toml"), "[hosts.skyforge]\n");
    writeFileSync(join(home, "locked", "config.json"), "{}");
    chmodSync(join(home, "locked"), 0o000);
    let bypass = true; // root (as in many containers) reads through mode 000: nothing to test there
    try {
      statSync(join(home, "locked", "fleet.toml"));
    } catch {
      bypass = false;
    }
    try {
      if (bypass) return;
      expect(bare(["check", sshRepo({ hosts: { file: join(home, "locked", "fleet.toml"), table: "hosts" } })]).status).toBe(2);
      expect(bare(["check", sshRepo({})], { PLUMBLINE_CONFIG: join(home, "locked", "config.json") }).status).toBe(2);
      expect(bare(["check", sshRepo({})], { HOME: "/nonexistent", XDG_CONFIG_HOME: join(home, "locked") }).status).toBe(2);
    } finally {
      chmodSync(join(home, "locked"), 0o755);
    }
  });
  test("baseline lines and errors are masked; a numeric name cannot break --json", () => {
    const home = tmp("pl-mask2-");
    const dir = sshRepo({ hosts: { env: "CI_FLEET" } });
    const wb = bare(["check", dir, "--write-baseline", join(home, "skyforge-base.json")], { CI_FLEET: "skyforge" });
    expect(wb.status).toBe(0);
    expect(wb.stdout).not.toMatch(/skyforge/i);
    const miss = bare(["check", dir, "--baseline", join(home, "skyforge.json")], { CI_FLEET: "skyforge" });
    expect(miss.status).toBe(2);
    expect(miss.stderr).not.toMatch(/skyforge/i);
    const r = bare(["check", sshRepo({}), "--json"], { CI_FLEET: "x", PLUMBLINE_HOSTS: "1" });
    const j = JSON.parse(r.stdout);
    expect(typeof j.files).toBe("number");
  });
  test("staged uses the configured hosts too", () => {
    const dir = repo({ "plumbline.json": '{"hosts":{"env":"CI_FLEET"}}', "a.sh": "true\n" }, { commit: true });
    writeFileSync(join(dir, "a.sh"), "true\nssh skyforge uptime\n");
    spawnSync("git", ["-C", dir, "add", "a.sh"]);
    expect(bare(["staged", dir, "--block"], { CI_FLEET: "skyforge" }).status).toBe(1);
  });
});

test("CLI: a baseline that is a FIFO exits 2 instead of blocking", () => {
  const dir = repo({ "a.ts": "export const a = 1;\n" }, { commit: true });
  expect(spawnSync("mkfifo", [join(dir, "fifo.json")]).status).toBe(0);
  const r = spawnSync(process.execPath, [CLI, "check", dir, "--baseline", join(dir, "fifo.json")], { encoding: "utf8", timeout: 10000 });
  expect(r.status).toBe(2);
  expect(r.stderr).toContain("baseline is not a regular file");
});

describe("host names never reach terminal output (v0.1.6)", () => {
  const run = (args: string[], env: Record<string, string>) =>
    spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8", env: { PATH: process.env.PATH ?? "", HOME: "/nonexistent", XDG_CONFIG_HOME: "/nonexistent", ...env } });
  const files = { "plumbline.json": '{"hosts":{"env":"CI_FLEET"}}', "ops/skyforge-deploy.sh": "ssh SkyForge uptime\n" };
  test("check: literal and path are masked, case-insensitively; the exit code is unchanged", () => {
    const dir = repo(files, { commit: true });
    const r = run(["check", dir], { CI_FLEET: "skyforge,other" });
    expect(r.status).toBe(1);
    expect(r.stdout).toContain("H3-fleet-host ops/<host>-deploy.sh:1");
    expect((r.stdout + r.stderr).toLowerCase()).not.toContain("skyforge");
  });
  test("check --json is masked too", () => {
    const dir = repo(files, { commit: true });
    const r = run(["check", dir, "--json"], { CI_FLEET: "skyforge" });
    expect(r.status).toBe(1);
    expect(JSON.parse(r.stdout).hits.length).toBeGreaterThan(0);
    expect(r.stdout.toLowerCase()).not.toContain("skyforge");
  });
  test("staged is masked", () => {
    const dir = repo({ "plumbline.json": '{"hosts":{"env":"CI_FLEET"}}', "a.sh": "true\n" }, { commit: true });
    writeFileSync(join(dir, "a.sh"), "true\nssh skyforge uptime\n");
    spawnSync("git", ["-C", dir, "add", "a.sh"]);
    const r = run(["staged", dir], { CI_FLEET: "skyforge" });
    expect(r.stderr).toContain("H3-fleet-host");
    expect(r.stderr.toLowerCase()).not.toContain("skyforge");
  });
  test("a name inside a longer word is left alone", () => {
    const dir = repo({ "plumbline.json": '{"hosts":{"env":"CI_FLEET"}}', "zedboard-notes.sh": "ssh zed uptime\n" }, { commit: true });
    const r = run(["check", dir], { CI_FLEET: "zed" });
    expect(r.stdout).toContain("zedboard-notes.sh");
    expect(r.stdout).toContain("<host>");
  });
});

describe("v0.1.9", () => {
  test("a second copy of a literal on the same line is its own hit; two regexes of one rule still count once", () => {
    expect(lits(added("src/a.ts", 'const a = ["10.20.0.5", "10.20.0.5"];'))).toEqual(["10.20.0.5", "10.20.0.5"]);
    expect(lits(added("src/a.ts", 'const u = "http://10.20.0.5/x";'))).toEqual(["10.20.0.5"]);
    // Both copies share the line's fingerprint, so a baseline holds the count for that unchanged line.
    const two = added("src/a.ts", 'const a = ["10.20.0.5", "10.20.0.5"];');
    expect(two[0].fp).toBe(two[1].fp);
    expect(newSinceBaseline(two, two.map((h) => h.fp))).toEqual([]);
    expect(newSinceBaseline([...two, two[0]], two.map((h) => h.fp))).toHaveLength(1);
  });
  test("standard host sources: absent adds nothing, a directory or FIFO in place of a file is an error", () => {
    const d = tmp("pl-std-");
    const env = { HOME: d, XDG_CONFIG_HOME: join(d, "xdg") };
    expect(fleetHosts({ ...env, PLUMBLINE_HOSTS_FILE: join(d, "missing"), PLUMBLINE_HOSTS_DIR: join(d, "nodir") })).toEqual([]);
    mkdirSync(join(d, "xdg", "plumbline", "hosts"), { recursive: true });
    expect(() => fleetHosts(env)).toThrow(ConfigError);
    spawnSync("mkfifo", [join(d, "fifo")]);
    expect(() => fleetHosts({ HOME: d, XDG_CONFIG_HOME: join(d, "none"), PLUMBLINE_HOSTS_FILE: join(d, "fifo") })).toThrow("is not a regular file");
    writeFileSync(join(d, "afile"), "x\n");
    expect(() => fleetHosts({ HOME: d, XDG_CONFIG_HOME: join(d, "none"), PLUMBLINE_HOSTS_DIR: join(d, "afile") })).toThrow(ConfigError);
  });
  test("standard and repo-block sources that exist but cannot be read are errors that never print the path", () => {
    const home = tmp("pl-acl19-skyforge-");
    mkdirSync(join(home, "locked", "hostdir", "skyforge"), { recursive: true });
    writeFileSync(join(home, "locked", "hosts"), "skyforge\n");
    chmodSync(join(home, "locked"), 0o000);
    let bypass = true;
    try {
      statSync(join(home, "locked", "hosts"));
    } catch {
      bypass = false;
    }
    try {
      if (bypass) return;
      const none = { HOME: "/nonexistent", XDG_CONFIG_HOME: "/nonexistent" };
      for (const env of [
        { ...none, PLUMBLINE_HOSTS_FILE: join(home, "locked", "hosts") },
        { ...none, PLUMBLINE_HOSTS_DIR: join(home, "locked", "hostdir") },
        { HOME: "/nonexistent", XDG_CONFIG_HOME: join(home, "locked") },
      ]) {
        let err: unknown;
        try { fleetHosts(env); } catch (e) { err = e; }
        expect(err).toBeInstanceOf(ConfigError);
        expect(String((err as Error).message)).not.toMatch(/skyforge|pl-acl19/);
      }
      for (const hosts of [{ file: join(home, "locked", "hosts") }, { dir: join(home, "locked", "hostdir") }]) {
        let err: unknown;
        try { resolveHosts({ tools: ["config-home"], hosts, source: "plumbline.json" }, home, { HOME: "/nonexistent", XDG_CONFIG_HOME: "/nonexistent" }); } catch (e) { err = e; }
        expect(err).toBeInstanceOf(ConfigError);
        expect(String((err as Error).message)).toMatch(/^plumbline\.json: hosts\.(file|dir) cannot be (read|listed)/);
        expect(String((err as Error).message)).not.toMatch(/skyforge|pl-acl19/);
      }
    } finally {
      chmodSync(join(home, "locked"), 0o755);
    }
  });
  test("the package exports ./config, so a caller resolves hosts the way the CLI does", async () => {
    const pkg = JSON.parse(require("node:fs").readFileSync(join(import.meta.dir, "..", "package.json"), "utf8"));
    expect(pkg.exports["./config"]).toBe("./src/config.ts");
    const mod = await import(join(import.meta.dir, "..", pkg.exports["./config"]));
    expect(typeof mod.resolveHosts).toBe("function");
    expect(typeof mod.loadRepoConfig).toBe("function");
    expect(mod.ConfigError).toBe(ConfigError);
  });
});

describe("v0.1.9 sweep", () => {
  test("a plumbline.json that is there but unreadable, or a FIFO, is an error rather than defaults", () => {
    const dir = tmp("pl-cfg19-");
    spawnSync("mkfifo", [join(dir, "plumbline.json")]);
    expect(() => loadRepoConfig(dir)).toThrow("is not a regular file");
    const d2 = tmp("pl-cfg19b-");
    mkdirSync(join(d2, "r"));
    writeFileSync(join(d2, "r", "plumbline.json"), '{"hosts":{"required":true}}');
    chmodSync(join(d2, "r"), 0o000);
    let bypass = true;
    try { statSync(join(d2, "r", "plumbline.json")); } catch { bypass = false; }
    try {
      if (!bypass) expect(() => loadRepoConfig(join(d2, "r"))).toThrow(ConfigError);
    } finally {
      chmodSync(join(d2, "r"), 0o755);
    }
    expect(loadRepoConfig(tmp("pl-cfg19c-"))).toEqual({ tools: ["config-home"] });
  });
});

describe("v0.1.9 closure", () => {
  test("repo config errors never print the config path, a configured value or a parser excerpt", () => {
    const d = tmp("pl-err-skyforge-");
    mkdirSync(join(d, "hostsdir"));
    const cases: [string, RegExp][] = [
      [`{"hosts":{"file":"${join(d, "hostsdir")}"}}`, /plumbline: plumbline\.json: hosts\.file is not a regular file/],
      ['{"hosts":{"file":"/srv/skyforge-list","required":true}}', /plumbline: plumbline\.json: hosts\.required is set .*hosts\.file\)/],
      ['{"hosts": skyforge}', /plumbline: plumbline\.json: not valid JSON\n/],
      ['{"/home/skyforge/x": 1}', /plumbline: plumbline\.json: has an unknown key \(known/],
      ['{"hosts":{"skyforge":1}}', /plumbline: plumbline\.json: "hosts" has an unknown key/],
      ['{"tools":["skyforge"]}', /plumbline: plumbline\.json: "tools" has an unknown tool/],
      ['{"baseline":"/srv/skyforge/base.json"}', /baseline file not found \(plumbline\.json "baseline"\)/],
      [`{"hosts":{"file":"${join(d, "fleet.toml")}","table":"skyforge"}}`, /hosts\.file has no table at the configured hosts\.table/],
    ];
    writeFileSync(join(d, "fleet.toml"), "[hosts]\n");
    for (const [json, want] of cases) {
      const r = repo({ "plumbline.json": json });
      // Isolated like bare(): no inherited PLUMBLINE_HOSTS* or user config can satisfy hosts.required.
      const out = spawnSync(process.execPath, [CLI, "check", r], { encoding: "utf8", env: { PATH: process.env.PATH ?? "", HOME: "/nonexistent", XDG_CONFIG_HOME: "/nonexistent" } });
      expect(out.status).toBe(2);
      expect(out.stderr).toMatch(want);
      expect(out.stderr).not.toMatch(/skyforge|pl-err|plumbline-test-/);
    }
  });
});

describe("review leftovers", () => {
  test("a repo directory whose name ends in a space is scanned, not silently skipped", () => {
    const parent = tmp("pl-space-");
    const dir = join(parent, "example-repo ");
    mkdirSync(dir);
    mkdirSync(join(parent, "example-repo")); // the trimmed name exists too: every file would look outside it
    g(dir, "init", "-q", "-b", "main");
    write(dir, { "a.ts": 'const ip = "10.20.0.1";\n' });
    g(dir, "add", "-A");
    expect(lits(check(dir, { hosts: HOSTS }).hits)).toEqual(["10.20.0.1"]);
  });
  test("a regex literal holding // does not hide a host later on the line", () => {
    for (const t of [
      'const s = `${ /https?:\\/\\//.test(u) ? "10.20.0.1" : "" }`;',
      'const ok = /https?:\\/\\//.test(u), h = "10.20.0.1";',
      'return /^\\/\\//.test(u) || "10.20.0.1";',
      'const f = (u) => /[//]"/.test(u) && "10.20.0.1";',
      'const ok = !!/https?:\\/\\//.test(u) && "10.20.0.1";',
    ]) expect([t, lits(added("src/a.ts", t))]).toEqual([t, ["10.20.0.1"]]);
  });
  test("a slash that is division or a JSX closer still lets the comment be stripped", () => {
    for (const t of [
      "const n = total / 2; // was 10.20.0.1",
      "const n = (a + b) / 2 / c; // was 10.20.0.1",
      'const n = i++ / 2 + "a/b".length; // was 10.20.0.1',
      "const n = x! / 2; // was 10.20.0.1",
      "return <A b={c} /> // was 10.20.0.1",
      "  /> // was 10.20.0.1",
      "const e = <p>a</p>; // was 10.20.0.1",
    ]) expect([t, added("src/a.tsx", t)]).toEqual([t, []]);
  });
  const level = () => parseDirectives("config.env", "# plumbline: bind LEVEL --level\n", emptyDirectives());
  test("a flag passed beside grep, or inside $(...) in its argument, is still a literal", () => {
    for (const t of [
      'grep -q ready "$(agent --level WARN)"',
      'grep -q ready "`agent --level WARN`"',
      'agent --label "run grep first" --level WARN',
      'agent --label "run grep first --level WARN"',
      'grep -q ready "agent --level WARN"',
    ]) expect([t, rules(added("ops/run.sh", t, level()))]).toEqual([t, ["D1a-bound-flag-literal"]]);
  });
  test("a grep or rg pattern argument is still a search, in every position it can take", () => {
    for (const t of [
      "grep -E 'a --level WARN' log",
      'grep -m 1 -A 2 "a --level WARN" log',
      'grep -e x -e "a --level WARN" log',
      'grep --regexp="a --level WARN" log',
      "rg -g '*.log' 'a --level WARN'",
      'grep -q "$(date) --level WARN" log',
      'x=$(grep -c "a --level WARN" log)',
      `sh -c 'cd x && grep -q "a --level WARN" log'`,
      'run("cd x && grep -q \'a --level WARN\' log")',
      'sh -c "cd x && grep -q \\"a --level WARN\\" log"',
      "grep -r --include '*.sh' 'a --level WARN' ops",
    ]) expect([t, added("ops/check.sh", t, level())]).toEqual([t, []]);
  });
  test("a relative external directives file cannot collide with a tracked <extra>/ path", () => {
    const ext = tmp("pl-r4-");
    writeFileSync(join(ext, "a.ts"), "// plumbline: registry\n");
    const dir = repo({ "<extra>/a.ts": 'const ip = "10.20.0.1";\n' });
    const run = (cmd: string[]) => spawnSync(process.execPath, [CLI, ...cmd, "--extra-directives", "a.ts"], { cwd: ext, encoding: "utf8", env: { PATH: process.env.PATH ?? "", HOME: "/nonexistent", XDG_CONFIG_HOME: "/nonexistent" } });
    expect(run(["check", dir]).status).toBe(1);
    expect(run(["staged", dir, "--block"]).status).toBe(1);
  });
  test("an external directives file is listed as a home by its basename", () => {
    const ext = join(tmp("pl-r4home-"), "shared.sh");
    writeFileSync(ext, "# plumbline: home\n");
    const out = cli(["check", repo({ "a.ts": "const x = 1;\n" }), "--extra-directives", ext]).stdout;
    expect(out).toContain("homes=shared.sh ");
  });
  test("a CIDR after a doubled slash in a URL path is not a host; the authority still is", () => {
    for (const t of [
      'const u = "https://example.com//10.20.0.0/24";',
      'const u = "https://example.com:8080//10.20.0.0/24";',
      'const u = "//example.com/x//10.20.0.0/24";',
    ]) expect([t, added("src/a.ts", t)]).toEqual([t, []]);
    for (const t of ['fetch("http://10.20.0.66/24")', 'fetch("//10.20.0.66/24")', 'fetch("https://u@10.20.0.66/24")', 'fetch("https://example.com/?next=http://10.20.0.66/24")'])
      expect([t, lits(added("src/a.ts", t))]).toEqual([t, ["10.20.0.66"]]);
  });
  test("added: ./ prefixes on registry and installed-as keys are ignored, like the file's own", () => {
    const d = emptyDirectives();
    d.registries.add("./fleet/known.ts");
    d.installedAs.push({ path: "/etc/app/app.conf", file: "././host/app.conf" });
    for (const file of ["fleet/known.ts", "./fleet/known.ts", "host/app.conf", "./host/app.conf"])
      expect([file, added(file, 'BRIDGE="10.20.0.1"', d)]).toEqual([file, []]);
  });
  test("a slash after a postfix ! or before a quoted path is division, not a regex", () => {
    for (const t of [
      'const n = x! / "a/ ".length; const h = "https://10.20.0.66";',
      'const n = f()! / "a/ ".length; const h = "https://10.20.0.66";',
      'const n = a[0]!! / "a/ ".length; const h = "https://10.20.0.66";',
      'const n = "s"! / "a/ ".length; const h = "https://10.20.0.66";',
      'const n = `t`! / "a/ ".length; const h = "https://10.20.0.66";',
      'return <p>Path: / "a/b" <a href="http://10.20.0.66">x</a></p>;',
    ]) expect([t, lits(added("src/a.tsx", t))]).toEqual([t, ["10.20.0.66"]]);
  });
  test("a long slash-heavy line is scanned in linear time", () => {
    const line = "x/".repeat(200_000); // 400 KB: seconds when each slash rereads the line
    const start = performance.now();
    expect(added("src/a.ts", line)).toEqual([]);
    expect(performance.now() - start).toBeLessThan(1000);
  });
  const flagged = (cmds: string[]) => {
    for (const t of cmds) expect([t, rules(added("ops/run.sh", t, level()))]).toEqual([t, ["D1a-bound-flag-literal"]]);
  };
  test("a quoted grep impersonator hides nothing that 0.1.9 reported", () =>
    flagged([`agent --label "grep" --script 'runner --level WARN'`, `sh -c 'grep -q "a --level WARN" log'`]));
  test("grep counts only in command position, past wrappers and option values", () => {
    flagged([`agent --tool rg --script 'runner --level WARN'`, `echo grep "x --level WARN"`]);
    for (const t of [
      "rg --ignore-file /dev/null 'x --level WARN'",
      "rg -r y 'a --level WARN' log",
      "cat f | xargs -n 1 grep 'a --level WARN'",
      "if ! LC_ALL=C sudo -n grep -q 'a --level WARN' log; then",
      "env -u X command git -C repo grep -n 'a --level WARN'",
      "- run: grep -q 'a --level WARN' log",
    ]) expect([t, added("ops/check.sh", t, level())]).toEqual([t, []]);
  });
  test("staged: an invalid --extra-directives stops the run even with nothing to scan", () => {
    const dir = repo({ "README.md": "x\n" });
    const ext = tmp("pl-extradir-");
    expect(cli(["staged", dir, "--extra-directives", ext]).status).toBe(2);
    expect(() => checkStaged(dir, { hosts: HOSTS, extraDirectives: ext })).toThrow(/not a regular file/);
  });
});

describe("D3 repeated endpoints", () => {
  const d3 = (dir: string) => check(dir, { hosts: HOSTS }).hits.filter((h) => h.rule === "D3-repeated-endpoint");
  const at = (dir: string) => d3(dir).map((h) => `${h.file}:${h.line} ${h.literal}`).sort();
  const url = 'export const u = "postgres://app:pw@db.example:5432/x";\n';
  const three = { "src/a.ts": url, "src/b.ts": url, "src/c.ts": url };
  test("D3 flags one target in 3 files, inline and host/port pair forms together", () => {
    const dir = repo({
      "src/a.ts": url,
      "src/b.ts": 'connect({\n  host: "DB.example",\n  port: 5432,\n});\n',
      "ops/c.sh": "curl db.example:5432\n",
    });
    expect(at(dir)).toEqual(["ops/c.sh:1 db.example:5432", "src/a.ts:1 db.example:5432", "src/b.ts:2 db.example:5432"]);
    expect(d3(dir).map((h) => h.tier)).toEqual(["advisory", "advisory", "advisory"]);
  });
  test("D3 counts distinct files: 2 files pass however often, a third flags", () => {
    const dir = repo({ "src/a.ts": url.repeat(3), "src/b.ts": url });
    expect(d3(dir)).toEqual([]);
    write(dir, { "src/c.ts": url });
    g(dir, "add", "src/c.ts");
    expect(d3(dir)).toHaveLength(5);
  });
  test("D3 never takes a file:line reference or a numeric password as a target", () => {
    const text = 'log("see engine.ts:308, run.sh:12 and app.service:40");\nconst s = { host: "main.py", port: 80 };\nconst d = "amqp://app.user:12345@db.example:5432";\n';
    const dir = repo({ "src/a.ts": text, "src/b.ts": text, "src/c.ts": text });
    expect([...new Set(lits(d3(dir)))]).toEqual(["db.example:5432"]);
  });
  test("D3 does not count test files, config homes, registries or env-format files", () => {
    const dir = repo({
      "src/a.ts": url, "src/b.ts": url,
      "src/a.test.ts": url, "test/c.ts": url, "fixtures/d.ts": url,
      "src/config.ts": url, "config.env": "DB=db.example:5432\n", "src/known.ts": "// plumbline: registry\n" + url,
    });
    expect(d3(dir)).toEqual([]);
    write(dir, { "src/c.ts": url });
    g(dir, "add", "src/c.ts");
    expect(d3(dir).map((h) => h.file).sort()).toEqual(["src/a.ts", "src/b.ts", "src/c.ts"]);
  });
  test("D3 is advisory: it never fails check, staged or added, and it can be baselined", () => {
    const dir = repo(three);
    const report = cli(["check", dir]);
    expect(report.status).toBe(0);
    expect(report.stdout).toContain("advisory D3-repeated-endpoint: 3");
    expect(cli(["staged", dir, "--block"]).status).toBe(0);
    expect(cli(["added", dir, "src/d.ts"], url).stdout.trim()).toBe("[]");
    const base = join(tmp("plumbline-d3-"), "b.json");
    expect(cli(["check", dir, "--write-baseline", base]).status).toBe(0);
    const after = cli(["check", dir, "--baseline", base]);
    expect(after.status).toBe(0);
    expect(after.stdout).not.toContain("D3-repeated-endpoint");
  });
  test("D3 known false class: a target only mentioned in prose strings still flags", () => {
    const prose = 'const help = "the server used to listen on db.example:5432";\n';
    expect(d3(repo({ "src/a.ts": prose, "src/b.ts": prose, "src/c.ts": prose }))).toHaveLength(3);
  });
  const found = (text: string) => [...new Set(lits(d3(repo({ "src/a.ts": text, "src/b.ts": text, "src/c.ts": text }))))].sort();
  test("D3 a very large group never changes the exit code", () => {
    const text = 'const u = "db.example:5432", h = process.env.DB_HOST ?? "x", ip = "10.20.0.1";\n'.repeat(25_000);
    const dir = repo({ "src/a.ts": text, "src/b.ts": text, "src/c.ts": text });
    // A small JSC stack makes a 20k-argument spread overflow, so the fixture can stay small.
    const r = spawnSync(process.execPath, [CLI, "check", dir], { encoding: "utf8", maxBuffer: 1 << 26, env: { ...process.env, BUN_JSC_maxPerThreadStackUsage: "200000" } });
    expect([r.status, r.stderr]).toEqual([1, ""]);
    expect(r.stdout).toContain("advisory D3-repeated-endpoint: 75000");
  }, 30_000);
  test("D3 takes no reference to a source file of another language as a target", () => {
    expect(found('log("engine.hpp:308 App.java:40 main.tf:12 View.vue:30 a.kt:11");\n')).toEqual([]);
  });
  test("D3 a host never borrows the port of the next object or mapping", () => {
    const text = [
      'x = [\n  { host: "a.example" },\n  { port: 5432 },\n];', 'x = {\n  host: "b.example",\n};\ny = { port: 5432 };',
      'host: "c.example"\n\nport: 5432', 'd:\n  host: "d.example"\ne:\n  port: 5432', 'host = "e.example"\nhost = "f.example"\nport = 5432',
      'x = { host: "g.example", tls: { on: true },\n  port: 5432 };', 'x = { port: 5432, host: "h.example" };',
    ].join("\n\n");
    expect(found(text)).toEqual(["f.example:5432", "g.example:5432", "h.example:5432"]);
  });
  test("D3 a numeric host must be a whole IPv4 address", () => {
    expect(found('v("1.2.3:40 999.1.1.1:80 1.2.3.4.5:80 127.0.0.1:5432");\n')).toEqual(["127.0.0.1:5432"]);
  });
  test("D3 skips the value of an image key", () => {
    expect(found('image: example.tool:16\n- image: "registry.example:5000/img:tag"\nurl: db.example:5432\n')).toEqual(["db.example:5432"]);
  });
  test("D3 reads only the authority of a URL", () => {
    expect(found('v("https://db.example:5432/path/artifact.example:2026?q=other.example:2027");\n')).toEqual(["db.example:5432"]);
  });
  test("D3 a long line of distinct candidates builds no hit until a group reaches 3 files", () => {
    const dir = repo({ "src/a.ts": `v("${Array.from({ length: 16_000 }, (_, i) => `h${i}.example:5432`).join(" ")}");\n` });
    const start = performance.now();
    expect(d3(dir)).toEqual([]);
    expect(performance.now() - start).toBeLessThan(3000);
  }, 30_000);
  test("D3 does not count a home named with a ./ path", () => {
    const u = 'u: "db.example:5432"\n';
    expect(d3(repo({ "loader.ts": "// plumbline: home ./settings.yaml\n", "settings.yaml": u, "a.yml": u, "b.yml": u }))).toEqual([]);
  });
  test("D3 takes no reference to a tracked file as a target", () => {
    const text = 'log("src/worker.ex:308", "db.example:5432");\n';
    expect([...new Set(lits(d3(repo({ "src/worker.ex": "x\n", "src/a.ts": text, "src/b.ts": text, "src/c.ts": text }))))]).toEqual(["db.example:5432"]);
  });
  test("D3 reads only the authority of a URL that starts with //", () => {
    expect(found('v("//cdn.example:443/x", "//web.example/payload/artifact.example:4400");\n')).toEqual(["cdn.example:443"]);
  });
  const foundYaml = (text: string) => [...new Set(lits(d3(repo({ "deploy/a.yaml": text, "deploy/b.yml": text, "deploy/c.yaml": text }))))].sort();
  test("D3 flags scheme URLs with a single-label host, while skipping bare single-label tokens and passwords", () => {
    expect(found([
      'const a = "postgres://db:5432/app";',
      'const b = "redis://user:12345@cache:6379/0";',
      'const c = "postgres://1234:5432/app";',
      'const d = "bare:5432 retry:10";',
    ].join("\n") + "\n")).toEqual(["cache:6379", "db:5432"]);
  });
  test("D3 flags bracketed IPv6 with a port and ignores invalid bracketed tokens", () => {
    expect(found([
      'const a = "[2001:db8::1]:8443";',
      'const b = "https://[2001:DB8::2]:8443/api/[2001:db8::9]:9999";',
      'const c = "[::ffff:192.0.2.1]:443";',
      'const bad = "[0:10]:80 [2001::db8::1]:80 [1.2.3.4]:80 arr[2001:db8::3]:8443";',
    ].join("\n") + "\n")).toEqual(["[2001:db8::1]:8443", "[2001:db8::2]:8443", "[::ffff:c000:201]:443"]);
    // Expanded and compressed IPv6 spellings and pair forms unify to one canonical target.
    const mixed = repo({
      "src/a.ts": 'const u = "https://[2001:0db8:0000:0000:0000:0000:0000:0001]:8443/api";\n',
      "src/b.ts": 'connect({ host: "2001:DB8::1", port: 8443 });\n',
      "src/c.ts": 'connect({ host: "[2001:db8::1]", port: 8443 });\n',
    });
    expect([...new Set(lits(d3(mixed)))]).toEqual(["[2001:db8::1]:8443"]);
  });
  test("D3 flags ports under 10 (1..9), preserves leading-zero ports and sentence periods, and rejects port 0 or fractional ports", () => {
    expect(found([
      'const a = "tcp://echo.example:7";',
      'const b = "postgres://db:9/app";',
      'const c = "[2001:db8::1]:7";',
      'const d = { host: "pair.example", port: 7 };',
      'const lz = "postgres://lz.example:05432/app";',
      'const lzPair = { host: "lzp.example", port: "05432" };',
      'log("listening on sent.example:5432.");',
      'log("see postgres://sentdb:5432.");',
      'const bad = "zero.example:0 https://db:7.5/app https://frac.example:7.5/app";',
      'const bad2 = { host: "zero.example", port: 0 };',
    ].join("\n") + "\n")).toEqual(["[2001:db8::1]:7", "db:9", "echo.example:7", "lz.example:5432", "lzp.example:5432", "pair.example:7", "sent.example:5432", "sentdb:5432"]);
  });
  test("D3 flags unquoted YAML host/port pairs without flagging unquoted code identifiers", () => {
    const yml = [
      "db:\n  host: db.example\n  port: 5432",
      "cache:\n  host: redis\n  port: 6379",
      "flow: { host: flow.example, port: 8080 }",
      "multilineFlow: {\n    host: mflow.example,\n  port: 8443\n}",
      "zeroIndentSeq:\n  host: zseq.example\n  labels:\n  - prod\n  port: 5432",
      "items:\n  - host: item.example\n    port: 7000",
      "skip:\n  host: null\n  port: 5432",
      "skip2:\n  host: true\n  port: 5432",
      "trailingHost:\n  host: trailing.example extra\n  port: 5432",
      "trailingPort:\n  host: tport.example\n  port: 5432 extra",
      "commaHost:\n  host: comma-h.example, extra\n  port: 5432",
      "commaPort:\n  host: comma-p.example\n  port: 5432, extra",
      "blankYaml:\n  port: 5432\n\n  host: blank-yaml.example",
      "nested:\n  host: nested.example\n  metrics:\n    port: 9000\n  port: 5432",
      "sep:\n  - host: first.example\n  - port: 5432",
      "port: 5432\n---\nhost: across-doc.example",
      'multilineStr: {\n  host: mstr.example,\n  note: "hello\n    port: 9000",\n  port: 5432\n}',
      'multilineBrace: {\n  host: mbrace.example,\n  note: "hello\n    } world",\n  port: 5432\n}',
    ].join("\n\n") + "\n";
    expect(foundYaml(yml)).toEqual([
      "blank-yaml.example:5432", "db.example:5432", "flow.example:8080", "item.example:7000", "mbrace.example:5432",
      "mflow.example:8443", "mstr.example:5432", "nested.example:5432", "redis:6379", "zseq.example:5432",
    ]);
    // Unquoted identifiers in TS/JS are variable reads, never host literals.
    expect(found("connect({ host: cfg.host, port: 5432 });\nconnect({ host: dbHost, port: 5432 });\n")).toEqual([]);
  });
  test("D3 flags quoted host and port keys", () => {
    expect(found([
      'const a = { "host": "json.example", "port": 5432 };',
      "const b = {\n  'hostname': 'single.example',\n  'port': '8443',\n};",
      'const c = {\n  "port": Number("6379"),\n  "host": "rev.example",\n};',
    ].join("\n") + "\n")).toEqual(["json.example:5432", "rev.example:6379", "single.example:8443"]);
    expect(foundYaml('"host": db.example\n"port": 5432\n')).toEqual(["db.example:5432"]);
  });
  test("D3 flags pairs where port comes before host, without borrowing across boundaries", () => {
    const ts = [
      'connect({\n  port: 5432,\n  host: "multi.example",\n});',
      'connect({\n  host: "blank-in-obj.example",\n\n  port: 5432,\n});',
      'const x = { port: 8443,\n  host: "open.example" };',
      'a.port = 5432;\nb.host = "other-owner.example";',
      'c.port = 5432;\nc.host = "same-owner.example";',
      'clients[0].port = 5432;\nclients[1].host = "indexed-other.example";',
      'clients[2].port = 5432;\nclients[2].host = "indexed-same.example";',
      'const prev = { port: 5432 };\nconst cur = {\n  host: "prev.example",\n};',
      'const arr = [\n  { port: 5432 },\n  { host: "arr.example" },\n];',
      'port: 5432\n\nhost: "blank.example"',
      'd:\n  port: 5432\ne:\n  host: "dedent.example"',
      'port = 5432\nhost = "first.example"\nhost = "second.example"',
      'host = "owned.example"\nport = 6379\nhost = "lone.example"',
    ].join("\n\n") + "\n";
    expect(found(ts)).toEqual([
      "blank-in-obj.example:5432", "first.example:5432", "indexed-same.example:5432",
      "multi.example:5432", "open.example:8443", "owned.example:6379", "same-owner.example:5432",
    ]);
    const yml = [
      "db:\n  port: 5432\n  host: rev.example",
      "items:\n  - port: 7000\n    host: item.example",
      "sep:\n  - port: 5432\n  - host: other.example",
      "nested:\n  metrics:\n    port: 9000\n  host: no-borrow.example",
    ].join("\n\n") + "\n";
    expect(foundYaml(yml)).toEqual(["item.example:7000", "rev.example:5432"]);
    const toml = [
      "[a]\nport = 5432\n[b]\nhost = \"cross.example\"",
      "[[backend]]\nport = 5432\n[[backend]]\nhost = \"array-cross.example\"",
      "[d]\nport = 5432\n[\"x]\"]\nhost = \"quoted-bracket.example\"",
      "[c]\nport = 5432\nhost = \"same.example\"",
    ].join("\n\n") + "\n";
    expect([...new Set(lits(d3(repo({ "a.toml": toml, "b.toml": toml, "c.toml": toml }))))]).toEqual(["same.example:5432"]);
  });
  test("D3 ignores nested ports, string interiors and template/multiline braces, and reports multiple objects on one line", () => {
    expect(found([
      'const a = { host: "pool.example", metrics: { port: 9000 }, port: 5432 };',
      'const b = { host: "inner-only.example", metrics: { port: 9000 } };',
      'const c = { metrics: { port: 9000 }, host: "inner-before.example" };',
      'const d = [{ host: "one.example", port: 5432 }, { port: 6379, host: "two.example" }];',
      'const e = { host: "brace.example", note: "}", port: 5432 };',
      'const f = { host: "in-str.example", note: \'"port": 5432\' };',
      'const g = {\n  host: "tpl.example",\n  note: `hello\n} world`,\n  port: 5432,\n};',
      'const h = {\n  host: "cont.example",\n  note: "hello \\\n} world",\n  port: 5432,\n};',
    ].join("\n") + "\n")).toEqual(["brace.example:5432", "cont.example:5432", "one.example:5432", "pool.example:5432", "tpl.example:5432", "two.example:6379"]);
  });
  test("D3 scans scheme-like, object-dense and deeply nested long lines in near-linear time", () => {
    const schemeNoise = `const s = "${"a+".repeat(40_000)}"; const u = "postgres://db:5432/app";\n`;
    const objs = `const list = [${Array.from({ length: 5000 }, (_, i) => `{ host: "h${i}.example", port: 5432 }`).join(", ")}];\n`;
    const revObjs = `const list = [${Array.from({ length: 5000 }, (_, i) => `{ port: 5432, host: "r${i}.example" }`).join(", ")}];\n`;
    const nested = `const n = ${'{host:"db.example",child:'.repeat(8000)}null${"}".repeat(8000)};\n`;
    const nestedTwoLines = `const n = ${'{host:"db.example",child:'.repeat(8000)}null\n${"}".repeat(8000)};\n`;
    const dir = repo({ "src/a.ts": schemeNoise, "src/b.ts": objs, "src/c.ts": revObjs, "src/d.ts": nested, "src/e.ts": nestedTwoLines });
    const start = performance.now();
    expect(d3(dir)).toEqual([]);
    expect(performance.now() - start).toBeLessThan(1500);
  });
});

test("a postfix ! set off by whitespace still divides", () => {
  for (const value of ["x !", "f() !", "a[0]\t!!", '"s" !', "é !", "x ! !", "x".padEnd(40) + "!"]) {
    const line = `const n = ${value} / "a/ ".length; const h = "https://10.20.0.66";`;
    expect([value, lits(added("src/a.ts", line))]).toEqual([value, ["10.20.0.66"]]);
  }
});

test("a prefix ! after a keyword still opens a regex", () => {
  expect(lits(added("src/a.ts", 'return ! /\\//.test(u) && "10.20.0.67";'))).toEqual(["10.20.0.67"]);
});

describe("#5 regex vs division", () => {
  test("a regex after a control statement's ) opens a regex, so a host later on the line is kept", () => {
    for (const t of [
      'if (ok) /[//]/.test(u); fetch("https://10.20.0.66");',
      'while (x) /a\\/\\//.exec(s); fetch("https://10.20.0.66");',
      'for (;;) /[//]/g.test(u); fetch("https://10.20.0.66");',
      'for await (const x of y) /[//]/.test(x); fetch("https://10.20.0.66");',
      'if (\n  ok\n) /[//]/.test(u); fetch("https://10.20.0.66");',
    ]) expect([t, lits(added("src/a.ts", t))]).toEqual([t, ["10.20.0.66"]]);
  });
  test("a / after a call's ) or an operand still divides, so a comment after it is stripped", () => {
    for (const t of ['const r = f(a) / 2; // see 10.20.0.1', 'if (a) x = b / c; // 10.20.0.1', 'const q = (a + b) / 2; // 10.20.0.1', 'iff (a) / 2; // 10.20.0.1'])
      expect([t, added("src/a.ts", t)]).toEqual([t, []]);
  });
  test("a regex body longer than 2,000 characters is still a regex, in code and in a template interpolation", () => {
    const long = "a".repeat(2100);
    expect(lits(added("src/a.ts", `const ok = /${long}[//]/.test(s); fetch("http://10.20.0.69");`))).toEqual(["10.20.0.69"]);
    expect(lits(added("src/a.ts", "const t = `${ /" + long + "[//]/.test(s) } http://10.20.0.69`;"))).toEqual(["10.20.0.69"]);
  });
  test("a / that starts a line opens a regex whatever ended the line before: ASI, CRLF and JSX text cannot hide a host", () => {
    const R = '/[//]/.test(s); fetch("https://10.20.0.66");';
    for (const [f, t] of [
      ["src/a.ts", "while (ok) {\nif (stop) break\n" + R + "\n}"], ["src/a.ts", 'import "./setup.js"\n' + R],
      ["src/a.ts", "type T = string\n" + R], ["src/a.ts", "export default\n" + R], ["src/a.ts", "const b = 1 /\n" + R],
      ["src/a.ts", "if (ok)\r\n" + R], ["src/a.ts", "x();\r\n\r\n" + R],
      ["src/a.tsx", "if (<span>(</span>)\n" + R], ["src/a.tsx", "if (<span>)</span>)\n" + R],
    ]) expect([t, lits(added(f, t))]).toEqual([t, ["10.20.0.66"]]);
  });
  test("a keyword used as a property name is not a control statement, so its ) still divides", () => {
    for (const t of [
      'const v = obj. if(1) / 2 + "a/ b // /home/alice";', 'const v = obj./* c */if(1) / 2 + "a/ b // /home/alice";',
      'const v = obj?.if(1) / 2 + "a/ b // /home/alice";', 'const v = πif(1) / 2 + "a/ b // /home/alice";',
      'const v = this.#if(1) / 2 + "a/ b // /home/alice";', 'const v = `${obj. if(1) / 2 + "a/ b // /home/alice"}`;',
    ]) expect([t, lits(added("src/a.ts", t))]).toEqual([t, ["/home/alice"]]);
  });
  test("a regex walk cut off by the line budget keeps the rest of the line instead of guessing", () => {
    const t = 'obj. else / "["; '.repeat(64) + "const ok = /" + "a".repeat(10_000) + String.raw`\/\//.test(s); fetch("https://10.20.0.66");`;
    expect(lits(added("src/a.ts", t))).toEqual(["10.20.0.66"]);
  });
  test("a line that starts a statement still opens a regex: after }, ;, an operator, a control ) or nothing", () => {
    for (const t of [
      'if (a) { x(); }\n/[//]/.test(u); fetch("https://10.20.0.71");',
      'x();\n/[//]/.test(u); fetch("https://10.20.0.71");',
      'const ok = a &&\n  /[//]/.test(u); fetch("https://10.20.0.71");',
      'if (ok)\n  /[//]/.test(u); fetch("https://10.20.0.71");',
      '/[//]/.test(u); fetch("https://10.20.0.71");',
      'const a = 1;\n\n// note\n/[//]/.test(u); fetch("https://10.20.0.71");',
    ]) expect([t, lits(added("src/a.ts", t))]).toEqual([t, ["10.20.0.71"]]);
  });
  test("a JSX self-closing /> on its own line is not a regex", () => {
    expect(added("src/a.tsx", 'const e = <Foo\n  a="1"\n/>; // 10.20.0.1')).toEqual([]);
  });
});

describe("#5 H2 URL authority", () => {
  test("an IP after // or @ in a URL's path or query is not its authority", () => {
    for (const t of ['fetch("https://example.com/search+//10.20.0.0/24")', 'fetch("https://example.com/users/@10.20.0.0/24")', 'fetch("https://example.com/a?x=1&y=//10.20.0.0/24")'])
      expect([t, added("src/a.ts", t)]).toEqual([t, []]);
  });
  test("extra slashes after a special scheme still lead to the authority", () => {
    for (const t of ['fetch("https:////10.20.0.66/24")', 'fetch("http:///10.20.0.66/24")'])
      expect([t, lits(added("src/a.ts", t))]).toEqual([t, ["10.20.0.66"]]);
  });
  test("the authority is still a hit: userinfo, a port, a non-special scheme, a nested URL, protocol-relative and ssh", () => {
    for (const t of [
      'const u = "postgres://app:pw@10.20.0.66:5432/db";',
      'const u = "https://10.20.0.66:8443/x/24";',
      'const u = "https://a.com/?next=https://u@10.20.0.66/24";',
      'const u = "//10.20.0.66/24";',
      'run("ssh deploy@10.20.0.66")',
      "const u = `https://${user??fallback}@10.20.0.66/24`;",
      'const u = "file://10.20.0.66/24";',
    ]) expect([t, lits(added("src/a.ts", t))]).toEqual([t, ["10.20.0.66"]]);
  });
  test("file: takes no extra slashes, so file:///IP is a path", () => {
    expect(added("src/a.ts", 'const u = "file:///10.20.0.66/24";')).toEqual([]);
  });
  test("many //IP candidates in one long URL are checked in linear time", () => {
    const t = 'const u = "https://public.example' + "/x//10.20.0.66/24".repeat(8000) + '";';
    const start = performance.now();
    expect(added("src/a.ts", t)).toEqual([]);
    expect(performance.now() - start).toBeLessThan(1000);
  });
});

test("#5: a long line of unclosed regex classes is still scanned in linear time", () => {
  const line = "x = [" + "/[".repeat(100_000) + '; const h = "10.20.0.66";';
  const start = performance.now();
  added("src/a.ts", line);
  expect(performance.now() - start).toBeLessThan(1000);
});
