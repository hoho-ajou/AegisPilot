# ML model

AegisPilot works without it. The ML model adds a learned score for PyPI packages, next to the rules (npm packages have their own model: [ml-npm.md](ml-npm.md)): it looks at how a release was published and at what its code does when it is installed or imported, and it scores how much the release looks like known malicious packages.

It is on by default. It runs with the Python standard library only (no scikit-learn, numpy or other packages), so nothing is installed for it: the guard downloads one model file (about 2 MB) on its first PyPI check, checks its SHA-256 and uses it from then on. It runs wherever the guard runs (Linux, macOS, WSL, Windows).

To turn it off, set `AEGIS_ML=0` (nothing is downloaded) or run `ml-uninstall` (the files are deleted and not downloaded again).

When the model could not be used for a check (for example, the download failed because the machine is offline), the result says so in one line: `ML not used for this check — run python3 guard_cli.py ml-install to install it now (a few seconds)`. The check then uses the rules alone.

## Download

The first PyPI check downloads the model file by itself. It waits at most 30 seconds per file; if the download fails, that check and the checks of the next 6 hours use the rules alone, and then it is tried again.

To download them ahead of time, or to retry at once, run in your own terminal (not through the agent):

```bash
python3 <guard>/guard_cli.py ml-install
```

`<guard>` is the AegisPilot folder: for the plugin, `~/.claude/plugins/cache/hoho-ajou/aegis-pilot/<version>`; for a manual install, the `guard/` folder of the clone.

This puts the model file listed in [guard/ml/models.json](../guard/ml/models.json) into `~/.aegis/ml/models/`, downloaded from the `ml-models-v3` release of this repository. It is JSON (a random forest written out as numbers), read by [guard/ml/forest.py](../guard/ml/forest.py).

Each model file is checked against the SHA-256 in `models.json` when it is installed and again before every check, and a file is parsed only after its hash matches. A file that differs is not used. Files over 64 MB (also after unpacking) are refused. `~/.aegis/` is a protected path, so the agent cannot change it without asking you, but other programs running as you can.

Options:

- `--from DIR` (or `--source DIR`) copies the model files from a folder instead of downloading them (offline machines). The hashes are checked the same way.
- `--yes` skips the typed confirmation.

`guard_cli.py verify` shows whether the ML model is installed and used. `guard_cli.py ml-uninstall` deletes `~/.aegis/ml/` and leaves a marker (`~/.aegis/ml.off`) so the files are not downloaded again; `ml-install` removes the marker.

Upgrading from version 1: `~/.aegis/ml/venv/` (scikit-learn, about 200 MB) is no longer used. `ml-install` leaves it in place and `verify` mentions it; you can delete it.

When the agent runs `ml-install` or `ml-uninstall`, AegisPilot asks you first, in both modes.

## What it changes

PyPI and npm packages from the registry are scored; npm has its own model, built the same way ([ml-npm.md](ml-npm.md)). git/URL installs, MCP servers, plugins and hooks are checked by the rules alone.

With the ML model installed, a PyPI package gets a second score next to the rules: the vulnerability score (OSV), the typosquat score and the ML score. The verdict is the stricter of the two, so installing the ML model never lowers a verdict. The model can raise a REVIEW, never a BLOCK: only a release OSV lists as malicious and the deny list block.

### Two stages: REVIEW or note

An ML result has a level:

| Level | When | Effect |
| --- | --- | --- |
| `review` — `[ML review]` | score ≥ 0.3119 **and** a risky behavior found in the code | raises the package to REVIEW |
| `note` — `[ML note]` | score ≥ 0.3119 without such a behavior | shown with its reasons; does not change the verdict |
| `pass` | below 0.3119 | nothing (an install-time behavior is still listed as a note) |

The model needs the code. When it cannot be read (no release file of 20 MB or less, an unreadable or AES-encrypted archive), the package gets no ML verdict and the rules decide alone: how a release was published never decides by itself. Version 2 had a second model for this case that scored the publishing profile alone; it was removed in 0.1.5, as the npm model never had one.

"Risky behavior in the code" means one of the severe install-time signals is present (code decoded and run, commands, code or network run at install or import, `setup.py` that runs commands, decodes, goes online, takes over the installation, or traces of data theft), or another behavior signal (network access, `exec`/`eval`, decoding, long encoded strings, external commands, a line over 1,000 characters, hiding signals) is present and raised the score.

The ML score is scaled so that the review threshold lands on the REVIEW threshold. On its own it can raise a package to REVIEW, never to BLOCK, and it is labelled "risk detected (ML)", not "malicious". A note is capped below the REVIEW line.

The model reads the release file it was trained on (the sdist when there is one), which is not always the file pip installs (often a wheel). The rules always read the file pip installs.

If the ML model cannot run (not installed, a model file changed, time limit of 45 seconds per package, any error), the verdict is made by the rules alone and the decision says why.

## How well it works

Results of the whole guard (rules and model together) are in [benchmark/README.md](../benchmark/README.md). The figures here are for the model alone.

| | |
| --- | --- |
| Malware published after July 2025, model trained only on earlier malware (468 releases) | 66.7% reach REVIEW |
| The same 468 releases with the author e-mail address taken away | 48.9% |
| Detection measured by name-grouped cross-validation (malware of one campaign under several names lands on both sides) | 95.5%: this overstates it |
| Ordinary packages wrongly raised to REVIEW, out-of-fold (each package counted once) | direct 3.0%, dependencies 2.0% |
| Ordinary packages held out from training (1,546: popular, long tail and new) | 2.7% raised to REVIEW (42), new packages 0.4% (2/520) |

The threshold is the lowest score that keeps ordinary packages wrongly raised to REVIEW at or under 3%, direct packages and dependencies counted apart, each package once. Counting per install command instead was tried and dropped: one popular dependency (pydantic is in about a sixth of the install commands) then decided the threshold alone.

Limits:

- **New malware unlike what was seen before** is the weak spot: about a third of the later malware above scores under the threshold. The rules, OSV and the 24-hour rule still check it.
- **Releases without an author e-mail address** score too low. The public upload records the malware details come from hold no such upload, while about a third of the ordinary training rows have no address, so the model learned a missing address as a sign of an ordinary package. The next model should not read the e-mail and author features.
- **Small or old ordinary packages** are raised to REVIEW more often than the average: 28.5% of the small ones (under 10 KB or at most three Python files) whose code uses the network, commands or similar, and 9.1% of those published before 2025 (1.2% of the later ones).
- **Taken-over packages** (a malicious release of an old, popular project) look like the project's history: the model rarely flags them.
- **Dependency attacks**: dependencies are scored only when they get the full scan (released within the last 30 days, or with code that runs at install); the others are checked against OSV for known vulnerabilities and malicious versions.
- **Agent-facing text** (instructions hidden in a README or docstring for a coding agent) is not a feature of the model.

## The model

| | |
| --- | --- |
| Used when | the code of the release could be read |
| Features | 30: 3 upload, 7 packaging, 20 code |
| Training rows | 3,857 malicious (pypi_malregistry and DataDog samples with an upload record, at most three with identical features), 6,379 ordinary (popular, long tail and new packages and their dependencies in scan scope) |
| Threshold | 0.3119, and a code behavior signal for REVIEW |

A random forest (300 trees), trained with scikit-learn 1.9.1 on 2026-12-14 by [training/pypi](../training/pypi/README.md) and converted to JSON ([guard/ml/convert.py](../guard/ml/convert.py)). The converted forest gives the same scores as scikit-learn (largest difference below 1e-12). The publishing details of the malware come from PyPI's own upload records (a public copy of PyPI's release metadata), since the releases are no longer on PyPI. That copy holds no upload without an author e-mail address (none of 416 ordinary ones checked), so all but one of the malicious training rows have one: see the limits above. The packages of the 0.1.4 benchmark are in the training data; the names of the 0.1.5 benchmark were set aside before training.

The project's age and its number of versions are not model inputs: a model that reads them is refused when it is loaded ([guard/ml/features.py](../guard/ml/features.py) `NOT_MODEL_INPUTS`). The age is still shown in the record, and new releases are covered by the 24-hour rule and the version comparison.

Features:

- **Upload**: free mail address, number of e-mail addresses, empty author.
- **Packaging**: wheel published, total size, number of dependencies, homepage, license, number of classifiers, summary length.
- **Code** (read as text and parsed, never run): Python files, lines, longest line, rate of hiding signals, and counts of `exec`/`eval`, decoding, long encoded strings, external commands, network access and data theft traces, both overall and in `setup.py`, an installation hook (`cmdclass`), and which of these run at import or install time, including decoded data passed straight to `exec`.

The reasons shown for an alert are the features that raised the score most for that package (TreeSHAP values, computed only for an alert), written as sentences.

## Network and files

- The first PyPI check (or `ml-install`) downloads the model file from `github.com` (the release of this repository). Nothing is sent but the request for the files. With `AEGIS_ML=0` or after `ml-uninstall`, nothing is downloaded.
- At check time the model reads the release file the guard already downloaded. When there is none, it downloads the release file itself from `files.pythonhosted.org` (sdist first, 20 MB or less). Nothing is sent anywhere else.
- Files: `~/.aegis/ml/` only.

## Settings

| Switch | Default | Effect |
| --- | --- | --- |
| `AEGIS_ML` | on (downloaded on first use), off after `ml-uninstall` | `0`: do not use or download the ML model; `1`: use it |
| `AEGIS_ML_DIR` | `~/.aegis/ml` | another folder for the models. It names the model files the guard loads, so a built guard reads it from a settings file only ([configuration.md](configuration.md#switches-that-a-built-guard-ignores-in-the-environment)) |
| `AEGIS_ML_TIMEOUT` | `45` | seconds per package |
