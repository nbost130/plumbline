<h1>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/nbost130/plumbline/main/assets/plumbline-dark.svg">
    <img alt="plumbline" src="https://raw.githubusercontent.com/nbost130/plumbline/main/assets/plumbline.svg" width="360">
  </picture>
</h1>

Measures a repo against its own rules. Each check is a tool, and each repo picks the tools it runs in
`plumbline.json`.

Tool #1, `config-home`, finds configuration values that were typed into code instead of living in the
repo's **config home**. Tool #2, `agent-files`, lists what in a repo's agent config runs code on your
machine or widens what an agent may do. See [agent-files](#agent-files).

The package is named `plumline` (the plum is the b) and installs from GitHub, `github:nbost130/plumbline#<tag>`; it is not on npm. The command answers to both `plumbline` and `plumline`.

## plumbline.json

```json
{
  "tools": ["config-home"],
  "baseline": "plumbline.baseline.json"
}
```

- `tools`: the tools this repo runs. Known today: `config-home`, `agent-files`. An empty list turns plumbline off.
- `baseline`: the accepted-findings file `check` compares against. `--baseline` on the command line wins.
- `hosts`: where this repo's fleet host names come from (see [Fleet host names](#fleet-host-names)).
- No file means `config-home` with no baseline. An unknown key or tool, or JSON that does not parse,
  stops the run with exit 2, so a typo never turns a check off quietly.

## The rule

Each repo has one config home: a config file plus the one typed module that loads it, validates it at
startup and stops on a bad value.

- Every timeout, limit, retry, port, host, path, flag and policy value is defined there, named, with its default.
- Only values that vary by host or deploy get an env or file override.
- Secrets come from a secret store, never the config home.
- Install scripts never write values into files they overwrite: host values live in an override file
  (for example under `/etc`), and units read them as `$VAR`.
- A config home does not exempt host literals. A home path or a private IP typed as a default is still
  a host value.

## Checks

| Rule | Tier | Finds |
|---|---|---|
| H1-home-path | warn | `/Users/<name>` or `/home/<name>` in code |
| H2-private-ip | warn | a private, CGNAT or tailnet IP (generic probe addresses excluded) |
| H3-fleet-host | warn | a `*.ts.net` name, or a configured fleet host name |
| D1a-bound-flag-literal | warn | a literal value for a flag that a `bind` directive ties to a config key |
| D1c-default-multi-home | advisory | the same key given a default in two or more files |
| D2-tunable-outside-home | advisory | a named timeout, limit or port constant defined outside the home |
| D3-repeated-endpoint | advisory | the same `host:port` target in 3 or more files outside the config home |
| K-declared-unread | advisory | a key declared in an env-format home that nothing reads |
| K-read-undeclared | advisory | a key read in code that no home declares |
| N-unitless-key | advisory | a duration key without a unit suffix (`_MS`, `_SEC`, `_BYTES`, ...) |

**Warn**-tier checks fail CI when a new hit is not in the baseline, and print in pre-commit. **Advisory**
checks are report lines and never fail.

D3 reads `host:port` inside one literal (including scheme URLs with a single-label host and bracketed
IPv6; in a URL, the authority only), and `host`/`port` pairs in either order within one object or YAML
mapping, within three lines (quoted or unquoted keys, and unquoted YAML values). It skips tests, docs,
config homes, registries, env-format files, `image:` tags, `file.ext:line` references and the names of
tracked files.
It does not read what a string is for, so a target that is only mentioned in prose still counts.

Terminal output names the rule, file, line and matched value (cut to one short line, with credentials
removed, for `agent-files`); source lines appear only with `--json`
and in `added` output. Exit codes: 0 clean, 1 new warn-tier hits, 2 usage error or the check could not
run (a failure never reads as a pass).

Not covered here, by design: secrets (use gitleaks) and env reads outside the loader module (use your
linter, for example Biome `noProcessEnv`).

## Use

```sh
# CI: fail on new warn-tier hits
bunx github:nbost130/plumbline#v0.1.10 check .
# accept today's debt once
bunx github:nbost130/plumbline#v0.1.10 check . --write-baseline plumbline.baseline.json
# pre-commit: added lines only; warns, or fails with --block
bunx github:nbost130/plumbline#v0.1.10 staged . [--block]
# write-time guard: JSON hits for the added text of one file
echo "$text" | bunx github:nbost130/plumbline#v0.1.10 added . src/file.ts
```

As a library: `import { check, checkAdded, checkStaged } from "plumline"`. To get the same host list
the CLI uses (standard sources, your user config, the repo's `hosts` block), use
`import { loadRepoConfig, resolveHosts } from "plumline/config"` and pass the result as `hosts`.

Each copy of a value counts: a line with the same IP twice gives two findings. Both share the line's
baseline fingerprint, so a baseline holds the count for that line. Editing the line changes its
fingerprint, so every copy on the edited line is new.

## agent-files

Agents and editors read files from the repo they open, and some of those files run commands. This tool
lists them, so you can read them before you trust a repo you just cloned:

```sh
# any directory, with or without a plumbline.json. Run bunx from outside the repo: it prefers a copy the repo supplies
bunx github:nbost130/plumbline#<tag> check path/to/clone --tools agent-files
```

It reads `CLAUDE.md` and `AGENTS.md` at any depth, `.claude/settings*.json`, `.claude/hooks/`, `.vscode/*.json`,
`.mcp.json` and `mcp.json` (Cursor's and VS Code's too), and the Codex, Cursor and Gemini equivalents. All rules are warn tier:

| Rule | Finds |
|---|---|
| A0-unreadable | an agent file or folder that cannot be opened, does not parse, is binary or too large, or is a broken link or one that leaves the repo. The list is not complete until it is gone |
| A1-fetch-run | a download or base64 decode whose output is run (`curl ... \| sh`, `bash <(curl ...)`, `eval(atob(...))`) |
| A2-remote-package | `npx`, `bunx`, `bun x`, `pnpm dlx`, `uvx` and the like, with a package |
| A3-hook | every registered hook, status line, credential helper, and task that starts when the folder opens |
| A4-permission | every allow-list entry, `bypassPermissions`, `dangerously*` switches, auto-approval settings |
| A5-mcp-server | every MCP server, with its command or URL |

- `--tools` runs exactly the tools it names. The repo's own tool list and baseline are ignored, so a repo
  cannot switch the check off or accept its own findings.
- To gate your own repo, put `agent-files` in `plumbline.json` and accept what is there with `--write-baseline`.
  A new hook, grant or server then fails CI. A change inside a script that a hook already runs does not.
- It runs in `check` only, not in `staged` or `added`. Fleet host names are masked only when `config-home` runs too.
- It reads the folder itself, not git's list, so files git ignores count too (`.claude/settings.local.json`, for one).
  In `node_modules` only files git tracks are read.
- The installed `plumbline` command starts Bun outside the repo, so it is safe to run inside one. `bun src/cli.ts` is not:
  Bun first runs the `preload` of a `bunfig.toml` in the current folder.
- It finds common shapes, not every trick. Not read: skills, agents and commands, plugins a setting enables,
  `env` values, and ordinary scripts.

## Declaring the home

Conventional homes are found automatically among tracked files: `config.env`, `.env.example`,
`config.{ts,toml,json,yaml}`, `src/config.ts`, `src/config/**`. Anything else uses a directive line
behind a comment marker:

```
# plumbline: home
// plumbline: home config.json
# plumbline: registry
# plumbline: bind VERIFY_MODE --verify-mode
# plumbline: installed-as /etc/app/config.env
```

- `home` marks this file as a config home. With a path, it names a comment-less JSON home from its loader.
- `registry` marks a deliberate table of host values; host literals are allowed in it.
- `bind KEY --flag` says the flag takes its value from KEY, so a literal value for that flag is a finding.
- `installed-as /abs/path` says this repo file is installed at that path on hosts. It is treated as an
  env-format override file: host values belong there.

A directive is the whole comment line. A line with anything after the arguments, or one inside a
string, is not a directive.

## Fleet host names

H3 matches host names you configure. Nothing is built in. The standard sources, merged:
`PLUMBLINE_HOSTS` (comma separated), the file in `PLUMBLINE_HOSTS_FILE` (one name per line), the
entry names of the directory in `PLUMBLINE_HOSTS_DIR`, and `${XDG_CONFIG_HOME:-~/.config}/plumbline/hosts`.
A source that is not there adds nothing. One that is there but cannot be read (no permission, a
directory where a file belongs, a FIFO) stops the run with exit 2, so the host list never shrinks
without a word. The error names the source, never its path.

A repo can add its own sources in `plumbline.json`:

```json
{
  "hosts": {
    "env": "FLEET_HOSTS",
    "file": "~/.config/fleet/hosts",
    "dir": "$FLEET_DIR",
    "names": ["build-1"],
    "required": true
  }
}
```

- `env`: the name of an environment variable holding names (comma or whitespace separated).
- `file`: one name per line, `#` comments. `dir`: each entry name is a host name. Both expand `~`,
  `$VAR` and `${VAR}`; a relative path is from the repo root. A source whose variable is unset is skipped.
- `table`: with `file`, read the file as TOML (`.toml`) or JSON (`.json`) and take the keys of this table
  (a dotted path such as `hosts` or `fleet.hosts`) as the names. An existing host registry stays the one
  home for the list. A missing file gives no names; a file without the table stops the run (exit 2).
- `names`: an inline list, only for names that are not private (the file is committed).
- `required`: `true` stops with exit 2 when no names are found at all, instead of running H3 against
  nothing. `"ci"` does the same only when `$CI` is set (and not `false` or `0`), so CI fails loudly
  while a local commit on a machine without a host list still runs.

### Your own host list

Where your host list lives differs per person, so it doesn't belong in a committed repo file. Point
plumbline at it once, in `${XDG_CONFIG_HOME:-~/.config}/plumbline/config.json` (or the file named by
`PLUMBLINE_CONFIG`):

```json
{ "hosts": { "file": "~/.config/fleet/fleet.toml", "table": "hosts" } }
```

It takes the same keys as the repo's `hosts` block except `required`, which stays the repo's call.
A relative path is from the config file's own directory. Every repo you check then sees your names, in
every process: terminal, editor, agents and git hooks alike, because nothing depends on an environment
variable reaching them. A missing default file is fine; a `PLUMBLINE_CONFIG` that names a missing file,
or a config that does not parse, stops the run (exit 2).

Host names are never printed. The summary line shows only `hosts=<count>`, and `check` (including
`--json`) and `staged` print every configured name as `<host>`, case-insensitively, in matched values
and file paths alike. CI log masking would not cover them: it hides a secret's whole value, not one
name inside a comma-separated list.

Private names usually stay out of the repo, so CI gets them from a secret:

```yaml
- run: bunx github:nbost130/plumbline#v0.1.10 check .
  env:
    FLEET_HOSTS: ${{ secrets.FLEET_HOSTS }}
```

With `"hosts": {"env": "FLEET_HOSTS", "required": "ci"}`, a CI run where the secret is missing fails
instead of quietly skipping H3, and pre-commit hooks keep working on machines without the list. Pull requests from forks don't receive secrets, so leave `required`
off in public repos that accept fork PRs.

## Baseline

`plumbline.baseline.json` is a sorted list of fingerprints: rule, file and a hash of the literal plus
the whitespace-normalized line. Line numbers are left out, so edits elsewhere do not churn it; a second
copy of a baselined literal on a different line is still new.

## Logo

The plum is the b. The lettering is Nunito ExtraBold (SIL Open Font License 1.1), converted to outlines. The files are in `assets/`.
