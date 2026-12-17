# AegisPilot

AegisPilot is a Claude Code plugin that checks what your coding agent is about to install or connect, before it runs. When the agent runs `pip install`, `npm install`, a `git+https://` or URL install, or changes a settings file to add an MCP server, a plugin or a hook, AegisPilot downloads the package and reads its code without executing it. It then allows the action, asks, or blocks it, and explains why.

> **Test release.** 0.1.5 is a test release (beta), not a stable release yet. Rules, messages and settings may still change. A stable release will be marked as such. Please tell us what goes wrong: see [Feedback](#feedback).

## Install

```bash
claude plugin marketplace add hoho-ajou/AegisPilot
claude plugin install aegis-pilot@hoho-ajou
```

Start a new Claude Code session after installing. Requires Python 3.11 or later as `python3` (on Windows, the Python launcher `py -3` also works). No Python packages are installed: AegisPilot uses the Python standard library and bundles one small library ([packaging](guard/_vendor/README.md)). On its first check it downloads its compiled part for your system (about 8 MB, hash-checked; see [docs/install.md](docs/install.md#the-compiled-module)). Other install methods (manual, Codex, system-wide) are in [docs/install.md](docs/install.md).

ML models add a learned score for PyPI and npm packages. The guard downloads them on first use (PyPI: one file, about 2 MB, on the first PyPI check; npm: one file, about 6 MB, on the first npm check), checks their SHA-256, and uses them next to the rules: a model can raise a REVIEW, never a BLOCK. `AEGIS_ML=0` turns them off. See [docs/ml.md](docs/ml.md) and [docs/ml-npm.md](docs/ml-npm.md).

## Feedback

Your reports decide what we fix first.

- **A safe package was blocked or asked about:** [report a false alarm](https://github.com/hoho-ajou/AegisPilot/issues/new?template=false-alarm.yml)
- **A malicious or vulnerable package got through:** [report a missed package](https://github.com/hoho-ajou/AegisPilot/issues/new?template=missed-package.yml)
- **Anything else:** [open an issue](https://github.com/hoho-ajou/AegisPilot/issues/new/choose) or write to hohojeonseung@gmail.com

Include the decision id from the message (for example `decision id D57eb`) if there was one. Remove paths, project names and tokens before you paste output.

## What you see

When the agent installs a release that OSV records as malicious, the command is stopped and you see (shortened):

```
[AegisPilot BLOCK] num2words 0.5.15
Reason    known malicious version: OSV records this release
          as malicious
Impact    a malicious version uploaded from a hijacked
          account (supply chain attack) may be installed
Evidence  MAL-2025-6794 known malicious version
Fix       check that the package is needed; if not, do not
          install it
```

A known vulnerability is a REVIEW, not a BLOCK: for `pip install pyyaml==5.3.1` (CVE-2020-14343, CRITICAL) Claude Code asks you first, and the card shows the fixed version (`pyyaml>=5.4`). Type `/aegis` in Claude Code to get any decision explained.

## Verdicts

- **BLOCK**: only two things: a release OSV records as malicious (a MAL- record), or a package on your deny list. The command is stopped.
- **REVIEW**: a rule flagged something that is not a BLOCK: dangerous code, also code that runs by itself (at install, at Python start, at import, or as a hook or MCP server the agent starts) and runs downloaded or hidden code, sends credentials or data out, opens a remote shell, registers itself to run at startup or deletes your files (shown with the rule, file and line), a known vulnerability (any severity, shown with the fixed version), a suspicious install step, a name close to a popular package, risky code new in this release, a version published less than 24 hours ago (shown with the newest version over a day old), an ML score at or above its review threshold. Or part of the install could not be checked. Claude Code asks you before the command runs.
- **ALLOW**: neither of the above. The command runs and nothing is shown. ALLOW means no evidence of a problem was found, not that the package is verified safe.

BLOCK and REVIEW differ in what is certain, not in how bad it could be: BLOCK is for a release already known to be malware or one you denied, REVIEW for what the code does (a static read cannot prove malice), what needs your context (a vulnerability in a part you may not use, a name you may have meant) or could not be checked. Both come with the evidence.

## Modes

AegisPilot runs in **user mode** by default: every REVIEW is decided by you, and a BLOCK is stopped. For unattended runs you can switch to **auto mode**, where nobody is asked: a held install stays stopped and the agent takes another version or package, or goes on without it. Actions that would turn the guard off or change it always ask you, in both modes. See [docs/usage.md](docs/usage.md#modes-user-and-auto).

## Documentation

- [docs/install.md](docs/install.md): plugin, manual and system install; several installs; updating and uninstalling
- [docs/usage.md](docs/usage.md): what is checked, verdicts, modes, `/aegis`, attack paths, self-protection
- [docs/configuration.md](docs/configuration.md): allow and deny lists, rule modules, private indexes, switches, cache
- [docs/how-it-works.md](docs/how-it-works.md): the pipeline, the behavior check, integrity checks, limits
- [docs/ml.md](docs/ml.md): the ML model: download, what it changes, the model and its training data, how to turn it off
- [docs/ml-npm.md](docs/ml-npm.md): the npm model
- [docs/privacy.md](docs/privacy.md): what is sent over the network and what is written to disk
- [guard/rules/README.md](guard/rules/README.md): rule files and how to write rule modules
- [benchmark/README.md](benchmark/README.md): detection, false-positive and latency measurements

## Repository

| Path | Contents |
| --- | --- |
| `guard/` | The plugin: hooks, decision engine, rules. This folder is what gets installed. |
| `docs/` | User documentation |
| `native/` | Rust source of the compiled part (`aegis_native`); released builds are downloaded, not shipped |
| `training/` | How the PyPI and npm ML models are trained |
| `tests/` | Tests. Run with `python3 scripts/run_tests.py` |
| `benchmark/` | Measurement scripts and results against public malware datasets and GuardDog |
| `scripts/` | `run_tests.py`, and `build_dist.py` for builds and release tags |

## License

Apache License 2.0. See [LICENSE](LICENSE).
