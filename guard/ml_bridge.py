"""
AegisPilot - bridge to the optional ML model (guard/ml).

The model runs with the Python standard library only (ml/forest.py). `ml/scan.py --json` still runs as a separate
process, with the guard's own interpreter in isolated mode (`sys.executable -I`), so a slow or failing model can be
timed out and never takes the guard down; only its JSON result comes back. Without the model files the verdict is
rule-based only.

The model files go into ~/.aegis/ml/models/ (ml/models.json: names and SHA-256). They are downloaded automatically on
the first PyPI check (ml_install.auto_install), or ahead of time with `python3 guard_cli.py ml-install`.

Settings
  AEGIS_ML          0 off (nothing is downloaded), 1 on      default: on, unless turned off with ml-uninstall
  AEGIS_ML_DIR      the ML folder            default: ~/.aegis/ml. It names the model files the guard loads, so a built
                                             guard reads it from the settings files only (switches.py)
  AEGIS_ML_TIMEOUT  seconds per package      default: 45

Rules
  - Never raises. On any failure it returns {"ok": False, "error": ...} and the verdict is rule-based.
  - The model files are checked against models.json (SHA-256) before every run, and scan.py parses a file only after
    its own check: ~/.aegis/ml can be written by anything that runs as the user. They are JSON (no pickle).
  - The model reads the release file the guard already downloaded (handoff); without it, it downloads the file itself
    by the rule it was trained with (sdist first, 20MB or less).
  - npm (ml_predict_npm): the npm models of models.json's "npm" block read the folder the guard unpacked, plus the
    registry's full document (fetched by scan.py). They are downloaded on the first npm check, apart from the PyPI
    ones; without an npm model, npm packages get the rules alone and no ML line.
"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import switches

ML_CODE = Path(__file__).resolve().parent / "ml"


def ml_dir() -> Path:
    return Path(switches.get("AEGIS_ML_DIR") or Path.home() / ".aegis" / "ml")


def models_dir() -> Path:
    return ml_dir() / "models"


def timeout() -> int:
    try:
        return int(os.environ.get("AEGIS_ML_TIMEOUT", "45"))
    except ValueError:
        return 45


def installed() -> bool:
    """The model files of models.json are there (not yet checked against their hashes), as downloaded or as the NPZ that
    ml/forest.load keeps in place of a file it has read once."""
    try:
        import ml_install
        models = ml_install.spec()["models"]
        return all((models_dir() / m["file"]).is_file()
                   or ml_install._npz_source(models_dir() / m["file"]) == m["sha256"] for m in models.values())
    except (OSError, ValueError, KeyError, TypeError):
        return False


def ml_enabled() -> bool:
    """AEGIS_ML=0 off, AEGIS_ML=1 on, unset = on unless the person removed it with ml-uninstall (the model files are
    downloaded on first use)."""
    flag = os.environ.get("AEGIS_ML")
    if flag is not None:
        return flag != "0"
    if installed():
        return True
    try:
        import ml_install
        return not ml_install.opted_out(ml_dir())
    except Exception:
        return False


def ml_predict(name: str, version: str | None = None, handoff: dict | None = None, stop=None) -> dict:
    """Score one package with the ML model. Always returns a dict; ok=False means no ML verdict.
    handoff = the collection step's result {"proj", "rel", "artifact": {"path", ...}|None}: the model then does not ask
    PyPI again."""
    flag = os.environ.get("AEGIS_ML")
    if flag == "0":
        return {"ok": False, "disabled": True, "error": "ML is off (AEGIS_ML=0)"}
    import ml_install
    if not installed():
        if flag is None and ml_install.opted_out(ml_dir()):
            return {"ok": False, "not_installed": True, "error": "ML turned off with ml-uninstall"}
        why = ml_install.auto_install(ml_dir())          # first use: download and hash-check the model files
        if why:
            return {"ok": False, "not_installed": True, "error": f"ML not installed: {why}"}
    problem = ml_install.check_models(models_dir())
    if problem:
        return {"ok": False, "error": f"ML model files not used: {problem} (run guard_cli.py ml-install)"}

    cmd = [sys.executable or "python3", "-I", str(ML_CODE / "scan.py"), name] + ([version] if version else []) + \
          ["--json", "--models", str(models_dir())]
    tmp_handoff = None
    try:
        if handoff:
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as fh:
                # one json.dumps (C encoder), not json.dump: that streams through the pure-Python encoder
                fh.write(json.dumps({"schema": "aegis.handoff/1", "package": name, "version": version, **handoff}))
                tmp_handoff = fh.name
            cmd += ["--handoff", tmp_handoff]
        return _run(cmd, stop)
    finally:
        if tmp_handoff:
            try:
                os.unlink(tmp_handoff)
            except OSError:
                pass


NPM_DOC_MAX = 16 * 1024 * 1024      # ml/scan.py's limit for the registry document: a larger one is left to it


def npm_wanted() -> bool:
    """The npm model may run (so the scan fetches the registry document for it beside the download)."""
    return os.environ.get("AEGIS_ML") != "0" and __import__("ml_install").has_group("npm")


def ml_predict_npm(name: str, version: str | None, pkg_dir, stop=None, packument: bytes | None = None) -> dict:
    """Score one npm package version, unpacked by the guard in `pkg_dir` (never run). Always returns a dict; ok=False
    means no ML verdict (no npm model released or installed, AEGIS_ML=0, failure). packument: the registry's full
    document the scan already fetched (sources/npm.full_document), handed over as a file (--packument) so the model
    does not download it again; without it (not fetched, too large) ml/scan.py fetches it itself, as before."""
    flag = os.environ.get("AEGIS_ML")
    if flag == "0":
        return {"ok": False, "disabled": True, "error": "ML is off (AEGIS_ML=0)"}
    import ml_install
    if not ml_install.has_group("npm"):
        return {"ok": False, "not_installed": True, "error": "no npm model released yet"}
    if ml_install.check_models(models_dir(), "npm"):
        if flag is None and ml_install.opted_out(ml_dir()):
            return {"ok": False, "not_installed": True, "error": "ML turned off with ml-uninstall"}
        why = ml_install.auto_install(ml_dir(), group="npm")
        if why:
            return {"ok": False, "not_installed": True, "error": f"npm ML not installed: {why}"}
    problem = ml_install.check_models(models_dir(), "npm")
    if problem:
        return {"ok": False, "error": f"npm ML model files not used: {problem} (run guard_cli.py ml-install)"}
    cmd = [sys.executable or "python3", "-I", str(ML_CODE / "scan.py"), name] + ([version] if version else []) + \
          ["--ecosystem", "npm", "--dir", str(pkg_dir), "--json", "--models", str(models_dir())]
    tmp_doc = None
    try:
        if packument is not None and len(packument) <= NPM_DOC_MAX:
            with tempfile.NamedTemporaryFile("wb", suffix=".json", delete=False) as fh:
                fh.write(packument)
                tmp_doc = fh.name
            cmd += ["--packument", tmp_doc]
        return _run(cmd, stop)
    finally:
        if tmp_doc:
            try:
                os.unlink(tmp_doc)
            except OSError:
                pass


STOP_POLL_SECONDS = 0.1


def _run(cmd: list, stop=None) -> dict:
    """Run ml/scan.py and read its JSON. Never raises. `stop` (an Event-like object): when it is set while the model
    runs (OSV lists the release as malicious, or another package of the command is a BLOCK), the process is killed and there is no ML result."""
    import time
    # -I: no PYTHON* variables, no user site folder, not the current folder (scan.py adds its own folder itself)
    if stop is None:                                   # nothing to watch: run to the end (or the time limit)
        try:
            p = subprocess.run(cmd, cwd=ML_CODE, capture_output=True, text=True, timeout=timeout())
        except subprocess.TimeoutExpired:
            return {"ok": False, "error": f"exceeded {timeout()}s"}
        except Exception as e:
            return {"ok": False, "error": f"run failed: {type(e).__name__}: {e}"}
        return _parse(p.stdout, p.stderr)
    try:
        p = subprocess.Popen(cmd, cwd=ML_CODE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    except Exception as e:
        return {"ok": False, "error": f"run failed: {type(e).__name__}: {e}"}
    end = time.monotonic() + timeout()
    while True:
        try:
            out, err = p.communicate(timeout=STOP_POLL_SECONDS)
            break
        except subprocess.TimeoutExpired:
            stopped = stop.is_set()
            if stopped or time.monotonic() >= end:
                p.kill()
                p.communicate()
                if stopped:
                    return {"ok": False, "stopped": True, "error": "stopped: the release is already a BLOCK"}
                return {"ok": False, "error": f"exceeded {timeout()}s"}
        except Exception as e:
            p.kill()
            try:
                p.wait(timeout=5)                      # reaped, not left as a zombie
            except Exception:                          # noqa: BLE001
                pass
            return {"ok": False, "error": f"run failed: {type(e).__name__}: {e}"}
    return _parse(out, err)


def _parse(out: str, err: str) -> dict:
    """ml/scan.py's JSON output as the bridge's result."""
    try:
        r = json.loads(out)
    except json.JSONDecodeError:
        tail = (err or out or "").strip().splitlines()[-1:] or [""]
        return {"ok": False, "error": f"could not parse result: {tail[0][:200]}"}
    if not isinstance(r, dict):
        return {"ok": False, "error": "could not parse result: not a JSON object"}
    if r.get("skipped"):                       # no model for this case (npm without its registry document, PyPI without readable code): silent
        return {"ok": False, "skipped": True, "error": r.get("error", "skipped")}
    if "error" in r:
        return {"ok": False, "error": r["error"]}
    try:
        return _result(r)
    except (KeyError, TypeError, AttributeError) as e:
        return {"ok": False, "error": f"incomplete result: {type(e).__name__}: {e}"}


def _result(r: dict) -> dict:
    reasons = r.get("reasons", {})
    return {
        "ok": True,
        "package": r.get("package"),
        "version": r.get("version"),
        "ml_score": r["ml_score"],
        "ml_score_exact": r.get("ml_score_exact", r["ml_score"]),
        "threshold": r["threshold"],
        "review_threshold": r.get("review_threshold", r["threshold"]),
        "alert": bool(r["alert"]),
        "level": r.get("level") or ("review" if r["alert"] else "pass"),
        "model": r.get("model"),
        "code_analyzed": r.get("code_analyzed"),
        "code_source": r.get("code_source"),
        # evidence shown to the developer: code behavior first, then the package profile
        "reasons": reasons.get("code_behavior", []) + reasons.get("package_profile", []),
        "notes": r.get("notes", []),
        "all_contributions": r.get("all_contributions", []),
        "contributions": r.get("contributions", "exact"),   # how the reasons were computed (ml/scan.py judge)
        "elapsed_sec": r.get("elapsed_sec"),
    }


def to_schema_item(ml: dict, name: str, version: str | None, ecosystem: str = "pypi") -> dict | None:
    """One results[] item for the report and dashboard."""
    if not ml or not ml.get("ok"):
        return None
    contribs = sorted(ml.get("all_contributions", []), key=lambda t: -(t.get("contribution") or 0))[:5]
    return {
        "package_name": name,
        "package_version": ml.get("version") or version or "",
        "ecosystem": ecosystem,
        "is_flagged": ml.get("level") == "review",
        "ml_alert": ml["alert"],
        "ml_level": ml.get("level"),
        "ml_score": ml["ml_score"],
        "model": ml.get("model") or "ml",
        "triggered_features": [
            {"feature": t["feature"], "value": t.get("value"),
             "importance": round(min(1.0, max(0.0, t.get("contribution") or 0)), 4),
             "desc": t.get("desc")}
            for t in contribs
        ],
        "notes": [{"feature": t["feature"], "value": t.get("value"), "desc": t.get("desc")}
                  for t in ml.get("notes", [])],
    }


if __name__ == "__main__":
    import sys
    if len(sys.argv) < 2:
        sys.exit("usage: python3 ml_bridge.py PACKAGE [VERSION]")
    res = ml_predict(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None)
    print(json.dumps(res, ensure_ascii=False, indent=2))
