# Checking the compiled part (native/)

The Rust code must give exactly the results of the Python code it stands for. That Python code stays in guard/ as
the reference: `behavior/python.py` `Interp`, `behavior/js.py` `Analyzer`, `lex`/`Parser`, and Python's `re` for rule
patterns. The guard always runs the Rust versions (`RsInterp`, `RsAnalyzer`); a check sets `python._INTERP = Interp`
or `js._ANALYZER = Analyzer` to get the reference result.

Build first: `python3 scripts/build_native.py`.

What was compared, and what a change to native/ should be compared on again:

| Check | Input | Compared |
|---|---|---|
| `tests/test_native.py` | short programs, a small package with local imports, rule patterns, literal search | facts, not-analyzed list, modules read; matches |
| Random Python programs | a generator of programs (calls, classes, imports, comprehensions, try, f-strings, built-ins, sinks), thousands of seeds | every Context field the analysis keeps (facts, downloaded, written, not_analyzed ...) and the exception |
| Built-in calls | random calls of str, list, dict, sorted, zip, json ... on known, unknown and tainted arguments, flowing into sinks | the same fields |
| Real Python files | a corpus of setup.py and package modules (about 200 files) | the same fields |
| JavaScript corpus | about 3,600 files from npm packages | the same fields; files given back to Python (NativeBail) |
| Packages | 80 PyPI and 31 npm packages, scanned end to end | verdict, reasons, findings, recorded capabilities, time |
| Test suite | `python3 scripts/run_tests.py` (without `AEGIS_CACHE=0`: the cache tests need the cache) | pass / fail |

Last result (2026-12-06, branch work/rust-required): 0 differences in every check, 111/111 packages with the same
verdict and reasons, 74/74 tests. The scripts that ran the random and corpus comparisons were kept outside the
repository; a proper benchmark replaces them before the release.

When a check differs: shrink the input to the smallest program that still differs, find the Python line the Rust
code does not follow, and fix the Rust code (the Python reference decides).
