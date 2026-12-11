# ML model for npm

The PyPI model ([ml.md](ml.md)) reads PyPI data and Python code. This page explains why npm got its own models instead of one model for both, which features they read, and how they are trained, measured and switched on.

**Status (2026-12-10):** model 7 (`aegis-ml-npm-full-7.json.gz`, 41 features, threshold 0.4442) is in `guard/ml/models.json` (npm_full only). The guard downloads it from the GitHub release `ml-models-npm-7` on the first npm check and checks its SHA-256. Until it can be downloaded, npm packages are checked by the rules alone (a failed automatic download is tried again after 6 hours, or at once with `guard_cli.py ml-install`).

**What the model can do:** raise a REVIEW, never a BLOCK. A score at or above 0.4442 becomes a REVIEW only when the package's code shows a behavior signal (two stages, below); package profile alone (no README, a free e-mail address, few keywords) never does. Install is blocked only for a release OSV lists as malicious (a MAL- record) and for the deny list.

## Results (model 7)

Trained with [training/npm](../training/npm/README.md): 17,203 malicious samples (DataDog, found before 2026-03-01; `compromised_lib` left out, since a hijacked release of a real library is the version-diff check's job) and 4,554 benign rows (popular, long tail, created in the last 30 days, and their dependencies). The threshold is the lowest one meeting every goal (all install commands 3%, popular / long tail / new 4% false REVIEW) on 5-fold out-of-fold scores grouped by package name, chosen before the final set was looked at.

Final set (final4, 2026-12-09): 607 benign install commands with their dependency trees, and the malicious samples found on or after 2026-03-01 that the rules miss. Dependencies count as the guard scans them: the command's packages, plus dependencies released within 30 days or with an install script.

| | model 7 | model 5 (reference) |
| --- | --- | --- |
| Threshold | 0.4442 | 0.2403 |
| False REVIEW, all / popular / long tail / new | 1.85% / 0% / 2.67% / 2.22% | 4.55% / 1.97% / 7.25% / 2.78% |
| Same, whole dependency tree scanned | 3.23% / 1.32% / 4.65% / 2.81% | 6.80% / 3.29% / 9.69% / 5.62% |
| Rule-missed malicious caught: two or more kinds of behavior | 77.0% | 82.0% |
| one kind of behavior | 55.5% | 64.1% |
| payload outside JavaScript | 40.3% | 31.5% |
| REVIEW from package profile alone (behavior zeroed) | 0 | 0 |

- **Not model inputs:** `age_days`, `n_versions` and `script_len` are still measured (the rules and reports use them) but the model does not read them. Newness is the rules' and the version diff's job (fresh releases are held, releases are compared with the previous one), and the script length had come to outweigh what the code does. `ml/scan.py` refuses an npm model that reads one of them.
- Weak spot: an empty or near-empty package whose payload is fetched later, and a payload in a binary or a non-JavaScript script: the code shows little, so the second stage keeps most of them at "note". The rule for install scripts that start a non-JavaScript program covers part of the second case.
- **Only npm_full is released.** A version whose registry document cannot be read (over 16 MB, no answer) gets no ML verdict and no ML line; the rules still check it.
- Model 2 (0.1.3, 44 features, threshold 0.2716) read the age, the version count and the script length; it is replaced.

## One model or two?

Every PyPI feature was checked for an npm counterpart that exists both in the malicious training samples and at install time in the guard:

| PyPI feature (group) | npm counterpart | Same quantity? |
| --- | --- | --- |
| n_versions, age_days (upload) | registry `time`: versions up to this one, days since `created` | yes, from the registry's full document |
| free_email, email_count, author_empty | package.json author / contributors / maintainers, registry maintainers | yes |
| has_home, has_license, summary_len, n_requires (packaging) | homepage/repository/bugs, license, description, dependencies | yes |
| total_size | the files the guard keeps | yes |
| has_wheel, n_classifiers | — (npm has no wheels or classifiers; keywords are not the same thing) | **no counterpart** |
| n_py, code_lines, obfuscation_rate, exec / decode / long_blob / process / network / sensitive counts | the same ideas in JavaScript (`eval`, `Function`, `vm`, `Buffer.from(…,'base64')`, `child_process`, `https`, `fetch`…) | same idea, **different measurement** (another language, another parser) |
| max_line_len | longest line | **different meaning**: a 1-line minified file is normal in npm, a strong sign of hidden code in PyPI |
| setup_* , install_hook | code the lifecycle scripts run (`preinstall`, `install`, `postinstall`), `node -e` | same idea, different mechanism |
| auto_* | calls at the top level of a file (not inside a function) | same idea |
| — | `recon_cnt` (os.hostname, userInfo… — dependency-confusion probes), `obf_ident_cnt` (javascript-obfuscator `_0x…`), `version_major` (999.9.9 tricks), `script_network`, `has_bin`, `has_gyp` | **npm only** |

About two thirds of the ideas carry over, but not the numbers behind them. A single forest over both ecosystems would have to learn each ecosystem's normal separately anyway (it would split on the ecosystem first), it would mislearn the features whose meaning differs (line length), it could not use the npm-only signals for PyPI or the PyPI-only ones for npm, and retraining it would void the PyPI model's measured numbers (2.0% false REVIEW, 93.0% recall), which were measured once on a frozen model.

**Decision: separate models, shared method.** npm has its own models and feature code; everything else is the PyPI model's: the same runtime (`forest.py`, JSON forests checked by SHA-256), the same two stages (an alert becomes REVIEW only with a behavior signal found in the code), the same scaling into the verdict (ML alone never blocks), the same way of choosing the threshold (false-alarm goals at install ages 0–30 days, then one measurement). `training/npm/train.py --joint-pypi` repeats the comparison with numbers: a forest on the 30 shared ideas trained on PyPI + npm against one trained on npm only, both measured on the npm test set.

## Features

`guard/ml/npm_features.py` and `guard/ml/js_code_features.py`, standard library only. The same code computes the training data and the guard's input, from a tarball/sample zip or from the guard's unpacked folder (a test checks they agree).

- **Registry (4 measured, 2 read by the model):** `n_maintainers`, `maint_free_email`; `n_versions` (published up to this version) and `age_days` (whole days since the package was created) are measured but not model inputs. From the registry's full document, which `ml/scan.py` fetches (up to 16 MB, 15 seconds; otherwise `npm_pkg` is used). The malicious samples of the DataDog dataset carry that document as it was when they were found (`package_info-*.json`).
- **Package (18):** package.json (dependencies, license, homepage, description, keywords, author/e-mail, bin, version major), file list (files, size, README, binding.gyp) and the lifecycle scripts (present, network commands, `node -e`; the length is measured but not a model input).
- **Code (22):** counts over the JavaScript files, the install-time versions of them (`install_*`: the files the lifecycle scripts run, followed through `npm run`, `sh`, `node -e`), and top-level calls (`auto_*`; a function called in place — `(function(){…})()` — counts as top level). Comments are removed first; a top-level `require('https')` alone is not a network call.
- **Time budget:** install-time files are always read in full; the others smallest first until 8 million characters, then only counted and measured (a malicious CLI sample carried 58 MB of bundles). The slowest of 750 samples took 13 s including zip decryption.

The released model `npm_full` reads 41 of the 44 (`npm_features.NOT_MODEL_INPUTS` lists the three left out). `npm_pkg` (without the registry features, for a version whose registry document cannot be read) is not released; without it such a version gets no ML verdict.

### Two stages

As for PyPI. The npm lists are in `npm_features.py`:

- severe (always a behavior signal when present): decoded data run as code, top-level `eval`/command calls, anything the install scripts run that executes strings, decodes, runs commands, goes online or touches secrets, traces of data theft, network commands or `node -e` in the install scripts;
- other behavior (a signal only when it also raised the score): top-level network calls, obfuscation, `eval`/decode/long encoded strings/obfuscator names, commands, network code, machine fingerprinting, an install script.

Line length and minified files are package profile in npm, not behavior.

## In the guard

npm packages go through the same per-package pipeline as PyPI (`scan_engine._scan_release`): the download, rules and behavior analysis, the dependency list, OSV and the ML model run at the same time, then the verdict. Once the version is unpacked, `ml_bridge.ml_predict_npm` runs `ml/scan.py --ecosystem npm --dir <unpacked>` in a separate process (45 s limit). When OSV lists the version as malicious, the model process is stopped, or not started if OSV answers first (the verdict is BLOCK either way). The result is used like the PyPI one: a model REVIEW can raise the verdict to REVIEW, never to BLOCK, and never lowers what the rules decided. Model files of the npm group are downloaded on the first npm check, apart from the PyPI ones (`ml_install`, group `npm`); a failure is remembered for npm only. `AEGIS_ML=0` and `ml-uninstall` turn off both. `guard_cli.py verify` shows an `ML (npm)` line.

Dependencies: a dependency released within the last 30 days, or one whose code runs at install (an install script), gets the full scan with the model included, at the same threshold, and is compared with its previous release; one released within a day is held for review. Every other dependency is checked against OSV only. Not covered by the model: npm packages installed from git or a URL (no registry history; the guard holds them for review).

## Training and measurement

See [training/npm/README.md](../training/npm/README.md). In short: malicious samples from the DataDog dataset (about 26,700 npm samples found 2024–2026, `malicious_intent` and `compromised_lib`), split by the day they were found; benign packages in three groups (popular, long tail, created in the last 30 days); names of the benchmark sets left out so the benchmark stays independent; identical malicious copies capped at three; `compromised_lib` left out of training; the threshold chosen from out-of-fold predictions on the training rows; the test sets measured once.
