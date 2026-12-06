"""
AegisPilot - the ML model's per-file code numbers, computed while the guard analyzes a PyPI release.

The PyPI model reads the release file it was trained on (the sdist, ml/features.pick_artifact), which is usually not
the file the guard analyzes (the wheel pip installs). Both hold most of the same .py files. So the guard computes the
model's numbers of every Python file it reads (aegis_native.ml_file_features: ml/code_features._file_features in
Rust, on one worker thread while the analysis goes on) and hands them to the model by file content; the model then
computes only the files its release has and the guard's does not. The model's features stay exactly what they were.

  Collector.add(raw, name)   one file's bytes as read by the analysis (a file seen before is skipped)
  Collector.result()         {key: numbers} once the analysis is over (ml/code_features.file_key, FILE_KEYS order)
  ml_file(meta, version)     the release file the model reads ({filename, url, size}) or None (metadata only)
  download(f, dest, stop)    that file, when it is not the one the guard downloaded
"""
from __future__ import annotations

import hashlib
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

# ml/code_features.FILE_KEYS (tests/test_ml_files.py checks they agree)
FILE_KEYS = ["n_py", "code_lines", "max_line_len", "exec_cnt", "decode_cnt", "long_blob_cnt", "process_cnt",
             "network_cnt", "sensitive_cnt", "setup_exec", "setup_decode", "setup_process", "setup_network",
             "setup_sensitive", "install_hook", "auto_process", "auto_network", "auto_exec", "decode_exec_chain"]
FSTRING_TOKEN = sys.version_info >= (3, 12)
ML_MAX_ARTIFACT = 20 * 1024 * 1024        # ml/features.MAX_ARTIFACT


def file_key(raw: bytes, is_setup: bool) -> str:
    """ml/code_features.file_key"""
    return hashlib.blake2b(raw, digest_size=16).hexdigest() + ("s" if is_setup else "")


class Collector:
    def __init__(self):
        import aegis_native
        self._fn = aegis_native.ml_file_features
        self._pool = ThreadPoolExecutor(1, thread_name_prefix="ml-files")
        self._futs: dict = {}

    def add(self, raw: bytes, name: str) -> None:
        setup = name.replace("\\", "/").rsplit("/", 1)[-1] == "setup.py"
        k = file_key(raw, setup)
        if k not in self._futs:
            self._futs[k] = self._pool.submit(self._fn, raw, setup, FSTRING_TOKEN)

    def result(self) -> dict:
        self._pool.shutdown(wait=True)
        out = {}
        for k, f in self._futs.items():
            try:
                d = f.result()
            except Exception:                    # noqa: BLE001 - the model computes that file itself
                continue
            if d is not None:
                out[k] = [d.get(x, 0) for x in FILE_KEYS]
        return out


def ml_file(release_files: list) -> dict | None:
    """ml/features.pick_artifact: the sdist first, 20 MB or less"""
    files = sorted(release_files or [], key=lambda f: f.get("packagetype") != "sdist")
    files = [f for f in files if (f.get("size") or 0) <= ML_MAX_ARTIFACT]
    return files[0] if files else None


def download(f: dict, dest: Path, stop=None) -> Path:
    """The model's release file, saved under dest (never unpacked here, never run)."""
    import net
    from sources import pypi
    url = str(f.get("url") or "")
    if not url.startswith(pypi.FILES_HOST):
        raise ValueError("file address in the PyPI metadata is not files.pythonhosted.org")
    with net.urlopen(url, timeout=60) as resp:
        raw = net.read_capped(resp, ML_MAX_ARTIFACT + 1, stop)
    if len(raw) > ML_MAX_ARTIFACT:
        raise ValueError("larger than 20MB")
    path = dest / (os.path.basename(str(f.get("filename") or "").replace("\\", "/")) or "artifact")
    path.write_bytes(raw)
    return path
