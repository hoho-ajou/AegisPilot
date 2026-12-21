# Installing AegisPilot

There are three ways to install AegisPilot. Use one of them.

In the commands below, `<guard>` is the AegisPilot folder: for the plugin, `~/.claude/plugins/cache/hoho-ajou/aegis-pilot/<version>`; for a manual install, the `guard/` folder of the clone (for example `~/AegisPilot/guard`); for a system install, `/opt/aegis-pilot`.

| Method | For | Who can turn it off |
| --- | --- | --- |
| [Plugin](#plugin-install-recommended) | Claude Code users | the user (`claude plugin disable`) |
| [Manual install from a clone](#manual-install-from-a-clone) | Claude Code without plugins, and Codex CLI | the user (edit the settings file) |
| [System install](#system-install-for-administrators) | administrators of shared or managed machines | root only |

## Requirements

| | Plugin | Manual | System |
| --- | --- | --- | --- |
| Python | 3.11 or later as `python3` (on Windows, `py -3` also works) | 3.11 or later as `python3` | 3.11 or later as `python3` |
| Python packages | none (the one library it needs, packaging, is bundled) | none | none |
| Agent | Claude Code with plugin support | Claude Code, or Codex CLI | Claude Code |
| Operating system | Linux, macOS, Windows, WSL (`sh` on the PATH; on Windows it comes with Git for Windows, which Claude Code uses there) | Linux, macOS, WSL | Linux or macOS |
| Privileges | none | none | root (`sudo`) |
| Network | PyPI, npm registry, OSV, and github.com for the compiled module and the ML models (see [privacy.md](privacy.md)) | same | same |

## Plugin install (recommended)

```bash
claude plugin marketplace add hoho-ajou/AegisPilot
claude plugin install aegis-pilot@hoho-ajou
```

Start a new Claude Code session afterwards. The plugin registers:

- a `PreToolUse` hook on `Bash` and `PowerShell` (`hooks/pretooluse_check.py`), which checks install and settings-change commands. On Windows Claude Code may run commands with its PowerShell tool; those are read the same way, including `cmd /c`, `powershell -Command` and `-EncodedCommand`, `Invoke-Expression` and `Start-Process`. If `python3` is the Microsoft Store alias, which runs no Python, the hooks run with the Python launcher (`py -3`);
- a `PreToolUse` hook on `Edit`, `MultiEdit` and `Write` (`hooks/pretooluse_editwrite_check.py`), which checks edits of agent settings, package-index settings and the guard's own files;
- a `SessionStart` hook, which prints a notice when Python 3.11 or later is missing, and a warning when the guard is also registered in a settings file;
- the `aegis` skill. Type `/aegis` (shown as `/aegis-pilot:aegis`) to get the last decision explained.

The marketplace entry pins the plugin to a release tag, so you get a released build with its checksum list.

## Manual install from a clone

Use this when you cannot use plugins, or for Codex CLI.

1. Clone a release tag. A release tag contains the checksum list the integrity check uses; the default branch does not.

   ```bash
   git clone --branch v1.0.0 https://github.com/hoho-ajou/AegisPilot.git ~/AegisPilot
   ```

2. Optional: check that the guard decides as expected. This changes no settings and needs network access to PyPI and OSV.

   ```bash
   python3 ~/AegisPilot/guard/guard_cli.py selftest
   ```

3. Print the hook settings. The command prints a `hooks` block with this clone's absolute paths. It never writes a settings file.

   ```bash
   python3 ~/AegisPilot/guard/guard_cli.py snippet
   ```

   Merge the output into `.claude/settings.json` of a project, or into `~/.claude/settings.json` for every project. Start a new session afterwards.

4. Optional: link the skill folder so that `/aegis` works.

   ```bash
   mkdir -p ~/.claude/skills
   ln -s ~/AegisPilot/guard/skills/aegis ~/.claude/skills/aegis
   ```

   The guard works the same without the skill. Only the `/aegis` explanation is missing.

### Codex CLI

```bash
python3 ~/AegisPilot/guard/guard_cli.py snippet codex
```

Merge the output into `~/.codex/hooks.json` (every project) or `<repo>/.codex/hooks.json` (that project), not both: Codex runs the hooks of both files, so the guard would check every command twice. Codex requires a project to be trusted before its project hooks run, and asks you to review new hooks with `/hooks`. The hook path in the output is quoted because Codex runs the command through your shell (`$SHELL -lc`).

Codex hooks cannot ask a person. Every action that would ask in Claude Code is refused in Codex, with the same reason. What the guard tells the person (the line Claude Code shows on screen) is shown by Codex as a warning, also when a command goes ahead. Where Claude Code offers `/aegis`, Codex messages point to the decision record `.aegis/last_review.json` (`python3 ~/AegisPilot/guard/guard_cli.py report` prints it).

## System install for administrators

A system install puts the guard where the agent cannot change it. An agent runs as the developer and cannot change root-owned files without `sudo`.

Run it from a fresh download that only root can change. The command runs that folder's code as root, so a folder you (or a program running as you) can write could have been changed together with its checksums and its checks. This downloads the release into a new root-owned folder and installs from there:

```bash
sudo sh -c 'd=$(mktemp -d) && git -c advice.detachedHead=false clone -q --depth 1 --branch v1.0.0 https://github.com/hoho-ajou/AegisPilot "$d" && python3 -I "$d/guard/guard_cli.py" system-install'
```

Add options such as `--managed-hooks-only` after `system-install`. From a folder that is not root-owned, or that other users can write (a clone in your home folder, the plugin folder), the command refuses and prints this command; `--from-user-folder` overrides that when you know the folder is unchanged. Either way, a guard whose files differ from its own checksums is not installed.

It does the following:

1. Copies the guard to `/opt/aegis-pilot`, owned by root, directories `0755`, files `0644`.
2. Compiles it there as root, so users cannot plant `.pyc` files.
3. Registers the hooks in Claude Code's managed settings with a drop-in file. Hooks in user or project settings cannot remove it.
   - Linux: `/etc/claude-code/managed-settings.d/aegis-pilot.json`
   - macOS: `/Library/Application Support/ClaudeCode/managed-settings.d/aegis-pilot.json`
4. Creates `/etc/aegis/config.json` for the administrator's switches, if it does not exist. See [configuration.md](configuration.md#environment-switches).

Options:

| Option | Effect |
| --- | --- |
| `--prefix DIR` | install somewhere other than `/opt/aegis-pilot` |
| `--managed-hooks-only` | also sets `allowManagedHooksOnly`: only managed hooks run. This turns off every user and project hook, not only other guard hooks. |
| `--dry-run` | print what would be done, including the drop-in file, and change nothing. Does not need root. |

Check the result:

```bash
python3 /opt/aegis-pilot/guard_cli.py verify
```

On WSL, `/etc/claude-code` is writable by the user, so a system install there is not out of the agent's reach. Codex has no system-wide hook location that the guard uses; Codex hooks stay per user or per project.

## The compiled module

Part of the guard is compiled (Rust, module `aegis_native`: parsing, interpreter walks, rule patterns). The release does not carry it: on its first check the guard downloads the build for your system (about 8 MB) from this repository's `native-<version>` GitHub release into `~/.aegis/native/models`, checks it against the SHA-256 in `guard/native.json`, and checks it again before every load. Builds exist for Linux x86-64 and ARM64 (glibc 2.17 or later), macOS ARM and Intel, and Windows; Python 3.10 or later. To download it ahead of time (for example before going offline), run in your own terminal:

```bash
python3 <guard>/guard_cli.py native-install
```

Offline, `native-install --from DIR` takes the file from a folder (still checked against `native.json`). Until the module is in place, or on a system with no build, the guard cannot check installs: it asks you before each one, with the reason. A failed download is tried again after 10 minutes. `guard_cli.py verify` shows which file is loaded. In a development checkout, a module built with `scripts/build_native.py` (`guard/aegis_native.*`) is used instead.

## The ML model

The ML models add a learned score for PyPI and npm packages. Nothing is installed for them: the guard downloads the PyPI model (one file, about 2 MB) on its first PyPI check and the npm model (one file, about 6 MB) on its first npm check, checks their SHA-256 and reads them with the Python standard library. `ml-install` downloads both. To download them ahead of time (for example before going offline), run in your own terminal:

```bash
python3 <guard>/guard_cli.py ml-install
```

`AEGIS_ML=0` turns it off without downloading anything; `ml-uninstall` deletes the files and keeps them from being downloaded again. Details, and what it changes in the verdicts: [ml.md](ml.md).

## Using more than one install

If the guard is registered twice (for example the plugin and a hook block in `~/.claude/settings.json`), every check runs twice. AegisPilot looks for this in three places:

- The plugin's `SessionStart` hook prints a warning when the guard is also registered in a settings file.
- `guard_cli.py snippet` and `guard_cli.py system-install` warn when another install exists and ask whether to skip or overwrite.
- `guard_cli.py installs` lists every AegisPilot install it finds: the plugin, guard hooks in settings files, and the system install.

```bash
python3 <guard>/guard_cli.py installs
```

In an interactive terminal, `installs` lets you choose the one to keep. The others are turned off:

| Install | How it is turned off |
| --- | --- |
| Plugin | disabled in settings |
| Guard hooks in a settings file | removed from the file. The previous file is kept with a `.bak` suffix. |
| System install | not changed. Remove it with `sudo python3 /opt/aegis-pilot/guard_cli.py system-uninstall`. |

When these commands run without a terminal (for example, run by an agent), they change nothing and only print the warning. If the agent runs `installs`, `repair`, `system-install`, `system-uninstall`, `ml-install`, `ml-uninstall` or `native-install`, AegisPilot asks you first. See [usage.md](usage.md#self-protection).

## Updating

Plugin: refresh the marketplace, update the plugin, and start a new session.

```bash
claude plugin marketplace update hoho-ajou
claude plugin update aegis-pilot@hoho-ajou
```

Manual install: check out the new release tag in the same folder (`git fetch --tags && git checkout v<version>`). The hook paths stay the same, so the settings need no change. If you moved the folder, run `guard_cli.py snippet` again and replace the old hook block.

System install: run the fresh-download command above again with the new release tag. It replaces the installed copy and the drop-in file, and keeps an existing `/etc/aegis/config.json`.

## Uninstalling

Run these yourself in a terminal. When the agent tries to turn off the guard, AegisPilot asks you first.

Plugin:

```bash
claude plugin uninstall aegis-pilot@hoho-ajou
claude plugin marketplace remove hoho-ajou      # optional
```

To turn it off without uninstalling: `claude plugin disable aegis-pilot@hoho-ajou`.

Manual install: remove the guard's hook entries from the settings file you merged them into, remove the `~/.claude/skills/aegis` link, and delete the clone.

System install:

```bash
sudo python3 /opt/aegis-pilot/guard_cli.py system-uninstall
```

This removes the managed-settings drop-in and the installed folder. It does not remove `/etc/aegis/`.

ML model: `python3 <guard>/guard_cli.py ml-uninstall` deletes `~/.aegis/ml/`.

Files the guard wrote stay until you delete them: `.aegis/` in each project and `~/.aegis/` in your home folder. See [privacy.md](privacy.md#files-written).
