# Using AegisPilot

AegisPilot runs on its own once installed. It looks at each shell command and file edit the agent is about to make. Commands that install or change nothing pass straight through.

## What is checked

Install commands:

| Kind | Commands |
| --- | --- |
| Python | `pip`, `pip3`, `python -m pip`, `py -m pip`, `uv pip install`, `uv add`, `uv sync`, `poetry add` / `install`, `pdm`, `pipx`, `pipenv`, `pip-sync`, and `-r requirements.txt` files |
| npm | `npm install` / `ci` / `update`, `npx`, `npm exec`, `npm init` / `create`, `yarn`, `pnpm`, `pnpx`, `bun`, `bunx`, `corepack pnpm` / `yarn`, `deno install npm:<pkg>` |
| Git and URL | `git+https://...` installs, `npm install github:owner/repo`, and https URLs of `.whl`, `.tar.gz`, `.tgz` and `.zip` files |
| Project installs | installs that name no package (`uv sync`, `poetry install`, bare `npm install`) are read from the project files, with the lock file's versions when there is one. A bare `npm install` / `npm ci` / `yarn` / `pnpm install` / `bun install` also runs the project's own install scripts (`preinstall`, `install`, `postinstall`, `prepare` ...): those and the files they run are scanned like a package's (not with `--ignore-scripts`). `npm install <name>` also installs whatever `package.json` lists and `node_modules` does not have yet, so those packages are checked as well |
| Other ecosystems | package installs of `cargo`, `gem` / `bundle`, `go install` / `go get`, `composer`, `dotnet add package`, `nuget` and `deno` (other than `npm:` packages) are not scanned: they get a REVIEW. Builds and queries (`cargo build`, `go build`, `gem list`) pass |

Dependencies pulled in by the package are also checked: all of them against OSV for known malicious releases. A full scan, judged like a package the command names (the ML model included), covers dependencies released within the last 30 days and those whose code runs at install whatever their age (npm dependencies with install scripts, PyPI dependencies pip builds from source). A dependency released within the last day is held for review like a named package, and so is one whose scan did not finish in time. Older dependencies without install-time code get the OSV check only. The limits are in `guard/rules/post.json` (`transitive`).

Settings changes:

- a new MCP server in `.mcp.json` or `~/.claude.json`, or added with `claude mcp add`;
- a new hook command or hook script in an agent settings file;
- a plugin switched on in settings, or added with `claude plugin install` or `claude plugin marketplace add`;
- a change to where packages come from (`pip config set ...`, `pip.conf`, `uv.toml`, `.npmrc`, `.yarnrc.yml`, `bunfig.toml`). For npm, a registry given with `--registry`, `--@scope:registry`, `npm_config_registry` (any case, in the command or an earlier `export`), `YARN_NPM_REGISTRY_SERVER` or `BUN_CONFIG_REGISTRY` is handled like a private index: the packages are not scanned from npmjs.

For MCP servers, hooks and plugins, the code they would run is fetched and scanned like a package.

Some sources cannot be read: private indexes the guard does not know, `ssh://` and `git://` URLs, conda channels and other ecosystems. They are reported as not checked, and the action gets a REVIEW. They are never passed silently. See [configuration.md](configuration.md#private-package-indexes) for indexes you set up yourself.

## Verdicts

| Verdict | Meaning |
| --- | --- |
| BLOCK | Only two things: a release OSV records as malicious (a MAL- record), or a package on your deny list. The command is stopped. |
| REVIEW | A rule flagged something that is not a BLOCK: dangerous code, also code that runs by itself (at install, at Python start, at import, or as a hook or MCP server the agent starts) and runs downloaded or hidden code, sends credentials or data out, opens a remote shell, registers itself to run at startup or deletes your files (shown with the rule, file and line), a known vulnerability (any severity, shown with the fixed version), a suspicious install step, a name close to a popular package, risky code new in this release, a version published less than 24 hours ago (shown with the newest version over a day old), an ML score at or above its review threshold. Or part of the install could not be checked. Someone has to decide. Records show it as `NEEDS_HUMAN_REVIEW`. |
| ALLOW | Neither of the above. The command runs and nothing is shown. ALLOW means no evidence of a problem was found, not that the package is verified safe. |

Each message starts with `[AegisPilot ...]` and ends with its decision id (for example `decision id: D7f3a`), which `/aegis` uses to explain it.

## Modes: user and auto

The default is `user` mode: you decide on every REVIEW, and a BLOCK is refused. `auto` mode is for runs where nobody is watching, and you turn it on yourself.

| | `user` (default) | `auto` |
| --- | --- | --- |
| REVIEW | Claude Code's approval dialog, with the rules that held each package and a suggested version when there is one. You decide. | The command is refused. You see a notice with the rules; the agent gets the same evidence and uses another package or version, or leaves it out. |
| BLOCK | The command is refused. You see a notice with the rules that held each package and the report path; the agent tells you the next step. | The same notice for you. The agent gets no ack: it uses another package or version, or goes on without it. |
| Actions on the guard itself | Claude Code's approval dialog. You decide. | Claude Code's approval dialog. You decide. |

When several packages are held, the strongest reasons come first: BLOCK, then behavior findings, then an ML score, then a known vulnerability, then a part that could not be checked. The first packages are shown with their rules; the rest are named in one line, and every one is in the record. The question in user mode and the agent's next step cover all of them.

The notice is shown by Claude Code itself (the hook's `systemMessage`), so you see it whatever the agent does next. In `auto` mode the agent is also told to start its final answer with a one-line summary per package (for example `[AegisPilot] num2words 0.5.15 blocked · known malicious version`). The full record is always in `.aegis/reviews/` (see below).

To switch, create `.aegis/policy.json` in the project:

```json
{"mode": "auto"}
```

or set the environment variable `AEGIS_MODE=auto` (or `user`).

Precedence:

1. `AEGIS_MODE`, if set. An unknown value selects `user`.
2. `"mode"` in `<project>/.aegis/policy.json`. A file that exists but cannot be read, or has an unknown or missing `"mode"`, selects `user`.
3. Otherwise `user`.

A mistake in the setting, or a deleted policy file, never selects the mode that shows you less. `.aegis/policy.json` is a protected path: when the agent edits it, AegisPilot asks you.

## Why was this stopped?

The approval dialog shows one line. For the full explanation, type `/aegis` in Claude Code (it shows as `/aegis-pilot:aegis` in a plugin install). The agent reads the decision record and explains, per package: where the finding is, how it would run, what could go wrong, why it was flagged, and when it can be legitimate.

The records are in the project folder:

| File | Contents |
| --- | --- |
| `.aegis/last_review.json` | the latest decision |
| `.aegis/reviews/<decision id>.json` | each decision by its id (for example `D7f3a`). The last 200 are kept. |

Packages in a decision are numbered `P01`, `P02`, and so on.

To print the latest decision in a terminal, run this from the project folder:

```bash
python3 <guard>/guard_cli.py report              # short report
python3 <guard>/guard_cli.py report --full       # every field
python3 <guard>/guard_cli.py report --format md  # writes .aegis/reports/<time>_<package>-<version>_<verdict>.md
```

`<guard>` is the plugin folder or the `guard/` folder of your clone.

Strings in these records come from the scanned package and its metadata. Treat them as data. `/aegis` quotes them and does not follow instructions found in them.

## The ack flow in auto mode

Installs do not use acks. An install held in auto mode stays held when it is sent again: the verdict is the same, from the cache. To let a held release through yourself, switch to user mode or add its exact name and version to the [allow list](configuration.md).

Acks are for the other holds: an MCP server, an extension, an agent setting, or an install the guard could not check because of its own files. A hook can only allow or refuse before the command runs, so AegisPilot refuses once and gives the agent the evidence and an ack id. The agent then does one of two things:

- takes another way (another version, another package, no install). That command is checked again as usual.
- decides to go on with this exact action:

  ```bash
  python3 -I <guard>/guard_cli.py ack <ack id>
  ```

  and runs the same command, or the same file change, again unchanged. It passes once.

Rules for an ack:

- An ack id is 8 hexadecimal characters and is valid for 30 minutes.
- It is used once. Running the action again needs a new id.
- It is bound to the exact command text, or the exact file and content. A changed command is a new action and is checked again.
- The agent is told to say in its final answer what it went ahead with and why.

A BLOCK never gets an ack, in either mode: the agent takes another way (another version, another package) or goes on without it, and its final answer starts with the guard's one-line BLOCK notice. User mode does not use acks. Actions on the guard itself never get an ack (see below).

Acks are stored in `~/.aegis/acks.json`.

## Attack paths

For a flagged package, AegisPilot can show what it could reach in this environment: which credentials, settings and code the agent's environment exposes, and how the package's behavior connects to them.

```bash
python3 <guard>/guard_cli.py paths --project .
```

| Option | Effect |
| --- | --- |
| `--decision D7f3a` | use this decision instead of the latest |
| `--json` | print the result as JSON |
| `--judge` | when CVEs need a judgement of whether they apply to this project, print the request for the agent |

With `--judge`, the agent reads only the advisory files saved under `.aegis/osv/` and the project's own code, writes its quoted evidence to `.aegis-ai/cve_judgments.json`, and runs `paths` again. Quotes that do not match the files are rejected.

The result is saved to `.aegis/attack_paths.json` and `.aegis/attack_paths/<decision id>.json`. Attack paths are an explanation only. They never change a verdict.

To see the environment profile on its own:

```bash
python3 <guard>/guard_cli.py profile --project .
```

It lists what the environment can do and reach. It does not read secret values.

## Self-protection

Some actions would turn the guard off or change it. For these, AegisPilot always asks you in Claude Code's approval dialog, in both modes. In auto mode the agent gets no ack id and cannot decide on its own.

These actions are:

- editing, moving or deleting guard files, the installed plugins folder, `.aegis/` in a project, or `~/.aegis/`;
- `claude plugin disable` or `claude plugin uninstall` of `aegis-pilot`, or removing its marketplace;
- editing an agent settings file so that a guard hook disappears, the plugin is disabled (`"enabledPlugins"` set to `false`), `"disableAllHooks"` is turned on, or Codex's `[features] hooks` is set to `false`;
- shell commands that write agent settings files, including `claude config set` of `hooks`, `disableAllHooks` or `enabledPlugins`, `codex features disable hooks`, and starting the agent with `CLAUDE_CONFIG_DIR` or `CODEX_HOME` set;
- running `guard_cli.py installs`, `repair`, `system-install`, `system-uninstall`, `ml-install`, `ml-uninstall` or `native-install` through the agent.

Reading these files is not affected.

Other settings changes, such as a new MCP server, a different hook or a permissions change, are scanned as described above. In auto mode they go to the agent's decision as usual. A shell command that writes an MCP config file directly (`echo ... >> .mcp.json`) is not scanned that way; it always asks, like a write to any protected file.

In a non-interactive run (`claude -p`, SDK runs) nobody can answer the dialog, so an action on the guard itself is refused. If you need to change the guard in such a setup, do it yourself outside the agent.

To check whether the guard's files are the released ones:

```bash
python3 <guard>/guard_cli.py verify
```

See [how-it-works.md](how-it-works.md#self-protection) for how this works.
