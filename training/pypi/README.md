# Training the PyPI model

The scripts that built PyPI model 3 (`aegis-ml-full-3.json.gz`, see [docs/ml.md](../../docs/ml.md)). They are not part of the guard. They need network access (PyPI, OSV, GitHub, the public ClickHouse demo server) and, for the download of ordinary packages and `train.py`, the packages in [guard/ml/requirements.txt](../../guard/ml/requirements.txt) (scikit-learn 1.9.1, numpy, shap, joblib, packaging) in a virtual environment of your own.

Data stays outside the repository. Malicious samples are only read as data (archives opened in memory, DataDog zips with the password `infected`); nothing is extracted to disk, installed or run. Run the scripts with `python3 -I`.

| Variable | Default | What |
| --- | --- | --- |
| `AEGIS_PYPI_DATA` | `../research/pypi-ml` next to the checkout | all data and output |
| `AEGIS_MALREG` | `$AEGIS_PYPI_DATA/malreg` | a clone of [pypi_malregistry](https://github.com/lxyeternal/pypi_malregistry) (`--filter=blob:none`) |
| `AEGIS_DATADOG` | `$AEGIS_PYPI_DATA/datadog` | a clone of the [DataDog dataset](https://github.com/DataDog/malicious-software-packages-dataset) (`--filter=blob:none`) |
| `AEGIS_OLD_BENCH` | `../research/b14` | an earlier benchmark whose packages become training data (`lists/mal_pypi*.jsonl`, `lists/ben_pypi.jsonl`, `lists/mal_index.json`) |

## Steps

```bash
cd training/pypi
# 1. malicious samples: names and git ids, at most three versions per name; compromised_lib left out
python3 -I pool.py
# 2. upload records of those names (also of deleted projects) from the public PyPI metadata table; names only are sent
python3 -I uploads.py $AEGIS_PYPI_DATA/ch_names.txt $AEGIS_PYPI_DATA/uploads.jsonl
# 3. keep the samples with an upload record and fetch their files
python3 -I fetch_mal.py
# 4. ordinary packages: popular, long tail and new (first upload within 30 days), and their dependencies the guard would scan
venv/bin/python -I collect_benign.py 1500
venv/bin/python -I collect_old.py
# 5. features, computed by guard/ml itself
python3 -I features.py mal $AEGIS_PYPI_DATA/mal.jsonl
python3 -I features.py old $AEGIS_PYPI_DATA/oldmal.jsonl
python3 -I features.py benign $AEGIS_PYPI_DATA/benign.jsonl
python3 -I features.py benign $AEGIS_PYPI_DATA/benign_old.jsonl benign_old
# 6. train, choose the threshold, convert (run from $AEGIS_PYPI_DATA)
cd $AEGIS_PYPI_DATA && venv/bin/python <checkout>/training/pypi/train.py mal.jsonl,oldmal.jsonl benign.jsonl,benign_old.jsonl \
    benign/tree.json,benign_old/tree.json out
```

Before step 6, write `$AEGIS_PYPI_DATA/bench15_mal_names.json` (`{"names": [...]}`): the malicious names set aside for the next benchmark. `train.py` leaves them out. For model 3 they were the names whose `crc32("bench15:" + name) % 100 < 20`.

`train.py` writes `aegis-ml-full-3.json.gz` (the file the guard downloads), `metrics.json`, `pinned.json` (the fixture of `tests/test_ml_v2.py`), `oof.npz` and `full.joblib` (not shipped).

## How the model is chosen

- **Inputs**: 21 features (size and code; `FEATS` in `train.py`). Behavior counts above 5 count as 5 (`CAP`): the split thresholds then all lie below 5, so the guard passes the uncapped counts and gets the same score. Author, e-mail and the other package metadata are left out. The project's age and its number of versions are measured but are not inputs (`guard/ml/features.py` `NOT_MODEL_INPUTS`; the guard refuses a model that reads them).
- **Malicious rows**: samples with an upload record only, since the publishing details must be what PyPI showed. The public table of these records holds no upload without an author e-mail address, so a model that reads the e-mail and author features learns a missing address as a sign of an ordinary package. At most three rows with identical features.
- **Threshold**: the lowest score at which ordinary packages wrongly raised to REVIEW stay at or under 3%, direct packages and dependencies counted apart, each package once, on 5-fold out-of-fold scores (folds grouped by name). A REVIEW also needs a code behavior signal, as in the guard.
- **Detection** is reported on a time split: a model trained on malware published before 2025-07 scores the malware published later. Name-grouped cross-validation is also reported but overstates it, because one campaign's malware under several names lands on both sides.
- 25% of the ordinary names (by `crc32(name) % 100 < 25`) are held out and reported apart.

## Model 3 (2026-12-14)

3,853 malicious and 6,379 ordinary training rows; threshold 0.3677. Out-of-fold false REVIEWs: direct 3.0%, dependencies 1.4%. Later malware (468) reaching REVIEW: 63.0% (name-grouped cross-validation: 94.3%). Held-out ordinary packages raised to REVIEW: 35 of 1,546 (2.3%).

Feature groups left out, measured the same way (later malware / popular, long tail, new ordinary packages raised to REVIEW):

| Left out | Features | Later malware | Popular | Long tail | New |
| --- | --- | --- | --- | --- | --- |
| nothing | 30 | 66.7% (48.9% with the e-mail address taken away) | 2.4% | 5.5% | 1.1% |
| author and e-mail | 27 | 62.6% | 1.8% | 4.7% | 2.4% |
| author, e-mail, size | 24 | 50.4% | 2.4% | 4.9% | 1.6% |
| author, e-mail, other metadata | 21 | 63.7% | 2.0% | 4.4% | 2.6% |
| the same, counts capped at 5 (model 3) | 21 | 63.0% | 1.9% | 4.3% | 2.6% |
| everything but code behavior | 18 | 37.3% | 3.0% | 3.6% | 2.2% |

5 is the only cap that was tried.
