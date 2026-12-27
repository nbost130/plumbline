# config-home

Finds configuration values that were typed into code instead of living in the repo's **config home**.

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
| K-declared-unread | advisory | a key declared in an env-format home that nothing reads |
| K-read-undeclared | advisory | a key read in code that no home declares |
| N-unitless-key | advisory | a duration key without a unit suffix (`_MS`, `_SEC`, `_BYTES`, ...) |

**Warn**-tier checks fail CI when a new hit is not in the baseline, and print in pre-commit. **Advisory**
checks are report lines and never fail.

Terminal output names the rule, file, line and matched value; source lines appear only with `--json`
and in `added` output. Exit codes: 0 clean, 1 new warn-tier hits, 2 usage error or the check could not
run (a failure never reads as a pass).

Not covered here, by design: secrets (use gitleaks) and env reads outside the loader module (use your
linter, for example Biome `noProcessEnv`).

## Use

```sh
# CI: fail on new warn-tier hits
bunx github:nbost130/config-home#v0.1.0 check . --baseline config-home.baseline.json
# accept today's debt once
bunx github:nbost130/config-home#v0.1.0 check . --write-baseline config-home.baseline.json
# pre-commit: added lines only; warns, or fails with --block
bunx github:nbost130/config-home#v0.1.0 staged . [--block]
# write-time guard: JSON hits for the added text of one file
echo "$text" | bunx github:nbost130/config-home#v0.1.0 added . src/file.ts
```

As a library: `import { check, checkAdded, checkStaged } from "config-home"`.

## Declaring the home

Conventional homes are found automatically among tracked files: `config.env`, `.env.example`,
`config.{ts,toml,json,yaml}`, `src/config.ts`, `src/config/**`. Anything else uses a directive line
behind a comment marker:

```
# config-home: home
// config-home: home config.json
# config-home: registry
# config-home: bind VERIFY_MODE --verify-mode
# config-home: installed-as /etc/app/config.env
```

- `home` marks this file as a config home. With a path, it names a comment-less JSON home from its loader.
- `registry` marks a deliberate table of host values; host literals are allowed in it.
- `bind KEY --flag` says the flag takes its value from KEY, so a literal value for that flag is a finding.
- `installed-as /abs/path` says this repo file is installed at that path on hosts. It is treated as an
  env-format override file: host values belong there.

A directive is the whole comment line. A line with anything after the arguments, or one inside a
string, is not a directive.

## Fleet host names

H3 matches host names you configure. Nothing is built in. Sources, merged:
`CONFIG_HOME_HOSTS` (comma separated), the file in `CONFIG_HOME_HOSTS_FILE` (one name per line), the
entry names of the directory in `CONFIG_HOME_HOSTS_DIR`, and `${XDG_CONFIG_HOME:-~/.config}/config-home/hosts`.

## Baseline

`config-home.baseline.json` is a sorted list of fingerprints: rule, file and a hash of the literal plus
the whitespace-normalized line. Line numbers are left out, so edits elsewhere do not churn it; a second
copy of a baselined literal on a different line is still new.
