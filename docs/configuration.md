# Configuration

AegisPilot works without configuration. This page lists what you can change, where it lives, and the default.

All files below that sit in `.aegis/` or `~/.aegis/` are protected paths. When the agent writes one of them, AegisPilot asks you first. Edit them yourself.

For the mode setting (`user` or `auto`), see [usage.md](usage.md#modes-user-and-auto).

## Allow and deny lists

Lists of packages that people have already judged.

| Layer | File | Notes |
| --- | --- | --- |
| system | `/etc/aegis/policy.json` | Meant to be owned by root, so the agent can read it but not change it. Wins over the project file. |
| project | `<project>/.aegis/policy.json` | The same file that holds `"mode"`. Protected, but only as strong as that protection. |

Default: no lists. Both files are read on every install decision.

Format:

```json
{
  "deny": [
    {"package": "leftpad", "versions": "*", "reason": "not approved", "approver": "security team"}
  ],
  "allow": [
    {"package": "corp-utils", "version": "1.4.2", "reason": "internal service", "approver": "platform team", "expires": "2026-12-31"}
  ]
}
```

Rules:

- **deny** matches by name. `"versions"` is `"*"` (every version, the default) or a list of exact versions. A match is a BLOCK, whatever the scan found.
- **allow** needs the exact name and the exact `"version"`. It can only turn a REVIEW into an ALLOW. It never lowers a BLOCK.
- An allow entry with `"expires"` (`YYYY-MM-DD`) stops applying after that date.
- Names are compared case-insensitively, with `-`, `_` and `.` treated as the same.
- deny wins over allow. System entries win over project entries.
- The decision record shows which entry applied and its source, reason and approver.
- A file that cannot be read is reported in the decision, and the decision is made without lists.

## Rule modules

The rule files shipped in `guard/rules/` are the base rules. Do not edit them; the integrity check would report them as changed. To add or change rules, write a rule module: a JSON file layered on top of the base rules.

| Location | Who | Read when |
| --- | --- | --- |
| `~/.aegis/rules/*.json` | user | the guard is installed in the user's own folders. Not read by a system install. |
| `/etc/aegis/rules/*.json` | administrator | the folder and files are owned by root and not writable by other users. Applied after user modules. |

Default: no modules. Within one location, modules are applied in file name order.

A module can add signals and rules, add or replace hard rules and post-scan rules, change single values (for example a threshold), append to lists (for example the names checked for impersonation), turn off base rules, and carry its own examples. A broken module is skipped as a whole and the guard runs with the rest.

Minimal example, which adds internal package names to the impersonation check:

```json
{
  "schema": 1,
  "name": "Company rules",
  "add": {"scoring.subscores.typosquat.popular_names": ["corp-sdk", "corp-auth"]}
}
```

Check which modules apply:

```bash
python3 <guard>/guard_cli.py verify          # lists applied and skipped modules
python3 <guard>/rule_check.py --modules      # status of each module, and runs its examples
```

The full format, with every key and a longer example, is in [guard/rules/README.md](../guard/rules/README.md).

## Private package indexes

AegisPilot scans what PyPI and the npm registry serve. It cannot scan packages from another index. Whether that matters depends on who chose the index:

| Index | Treated as |
| --- | --- |
| Found in a config file (`pip.conf`, `uv.toml`, `.npmrc`, ...) or in the session's environment, and not added by the agent | trusted: your own setting. Recorded when first seen. Not flagged. |
| Added by the agent: `pip config set ...`, an edit of an index config file, or a shell command that writes one | not trusted. The install gets a REVIEW (in auto mode, the agent's decision). |
| Named in the install command itself (`-i`, `--index-url`, `--registry`, `PIP_INDEX_URL=...` in the command, an `-i` line in a requirements file) | not trusted, unless it is an index you already use |

Default: no index is known until one is seen.

To use a company index, set it up yourself, outside the agent, before the agent uses it. For example, in your own terminal:

```bash
pip config set global.index-url https://pypi.corp.example/simple
```

State is kept in `~/.aegis/indexes.json`. A config file written by something the guard does not see (for example a script run outside the agent) is treated as your own setting.

## Environment switches

Switches are environment variables named `AEGIS_*`.

### Switches read from the environment

These cannot turn a REVIEW or BLOCK of the rules into an ALLOW, so they are always read from the environment.

| Switch | Default | Values |
| --- | --- | --- |
| `AEGIS_MODE` | not set (`user`, or the project's `.aegis/policy.json`) | `user`, `auto` |
| `AEGIS_FAIL_CLOSED` | `0` | `1`: when the guard cannot finish (time limit, internal error), it refuses the command instead of asking |
| `AEGIS_SCAN_PROCESSES` | `1` | `0`: scan several packages with threads only, no worker processes |
| `AEGIS_ML` | on: the [ML model](ml.md) is downloaded on the first PyPI check (off after `ml-uninstall`) | `0`: do not use or download it |
| `AEGIS_ML_TIMEOUT` | `45` | seconds the ML model may take per package |

### Switches that a built guard ignores in the environment

These switches can weaken the checks. An agent could set them for every later session, for example by writing `export ...` into `~/.bashrc`. So a built guard (the plugin, a release tag clone, a system install) ignores them in the environment and reads them only from a settings file:

| File | Read when |
| --- | --- |
| `/etc/aegis/config.json` | it is owned by root and not writable by group or others. Wins over the user file. |
| `~/.aegis/config.json` | the guard is installed in the user's folders. Not read by a system install. |

Format:

```json
{"env": {"AEGIS_CACHE": "0"}}
```

| Switch | Default | Effect |
| --- | --- | --- |
| `AEGIS_RULES_DIR` | the `rules/` folder of the guard | read the base rules from another folder |
| `AEGIS_RULE_MODULES` | `1` | `0`: do not apply rule modules |
| `AEGIS_MCP_SCAN` | `1` | `0`: do not scan the code of MCP servers, plugins and hooks; only check their registration |
| `AEGIS_SYSTEM_POLICY` | `/etc/aegis/policy.json` | read the system allow and deny lists from another file |
| `AEGIS_HOOK_DEADLINE_SECONDS` | `570` | time limit of one check. When it is reached, the command is not checked and the guard asks (or refuses with `AEGIS_FAIL_CLOSED=1`). |
| `AEGIS_ARTIFACT_POLICY` | `installed` | which release file of a PyPI package to read. `installed`: the file pip would install (a compatible wheel, else the sdist). `sdist_first`: the sdist when there is one. |
| `AEGIS_CACHE` | `1` | `0`: turn off the verdict cache (below) |
| `AEGIS_FACTS_CACHE` | `1` | `0`: turn off the per-file analysis cache (`~/.aegis/cache/facts.sqlite`): what the behavior check found in a file is reused when the same file content comes again, for example in the next release of a package |
| `AEGIS_PRESCAN` | `1` | `0`: do not check a project's dependencies in the background when a dependency file is written (below) |
| `AEGIS_ML_DIR` | `~/.aegis/ml` | the folder of the [ML model](ml.md) (its model files) |

`guard_cli.py verify` lists switches that are set in the environment but ignored.

In a clone of the default branch (not a release build), these switches are read from the environment.

## Checking dependencies before the install

On by default (off with `AEGIS_PRESCAN=0` or with the verdict cache off). When the agent writes `requirements*.txt`, `pyproject.toml`, `setup.cfg`, `Pipfile`, a lock file (`uv.lock`, `poetry.lock`, `pdm.lock`, `Pipfile.lock`), `package.json` or `package-lock.json`, a `PostToolUse` hook starts the checks the matching install (`pip install -r <file>`, `pip install .`, `npm install`) will need, in the background. It makes no decision and shows nothing: it only fills the verdict cache, with more time for the dependency scans than an install gets (nobody waits on it). Each finished scan is written to the cache at once. The install command is still checked as always: a background check still running then is stopped, and the install takes what it finished and scans the rest itself, so an install is never slower for it.

## Verdict cache

On by default. When a command is held and the agent runs it again with one line changed, the packages that passed are not scanned again, and a file already checked in one project is not checked again in another.

| | |
| --- | --- |
| Turn off | `"AEGIS_CACHE": "0"` in `~/.aegis/config.json` or `/etc/aegis/config.json` |
| File | `~/.aegis/cache/verdicts.json` (per user); auto mode's holds in `<project>/.aegis/cache/verdicts.json` |
| Lifetime | 6 hours per entry, at most 4000 entries |

What is cached:

- every verdict of a completed scan (ALLOW, REVIEW, BLOCK), PyPI and npm, named packages and dependencies alike: a held package that comes back is held again at once. Failed or stopped scans are not kept.
- the exact file the installer gets: for PyPI the file name and its SHA-256 (a wheel and an sdist are separate entries, so a file added to an old release later is a new entry), for npm the version's integrity hash.
- never a release under a day old.
- OSV is asked again every time an entry is reused; a version with any OSV record is scanned again.
- a new guard version, new rules, new ML models, or ML switched on or off empties the cache.
- only within the guard's install decision: `guard_cli.py scan` and the benchmark always scan.

The folder is a protected path (writing it through the agent's tools asks the person first) and entries are plain JSON. An agent able to plant an entry some other way can already run code that installs around the guard.
