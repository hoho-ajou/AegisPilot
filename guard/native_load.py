"""The compiled part of the guard (module aegis_native, built from native/): which file to load, and loading it.

A release does not carry the module: guard/native.json lists one build per system (OS and CPU) with its SHA-256, and
the first check downloads the one for this machine from the GitHub release named there, as the ML model files are
downloaded (ml_install, group "native"). It is kept in ~/.aegis/native/models (AEGIS_NATIVE_DIR) and its SHA-256 is
checked against native.json before every load, since anything running as this user can write that folder.

Order: a module built in this checkout (guard/aegis_native.*, scripts/build_native.py: development) first, then the
downloaded file. Without either, load() raises NativeMissing with the reason; the hook then asks before each install
(nothing can be checked), as for any guard failure. A failed download is tried again after RETRY_SECONDS.
Standard library only; imports nothing from the guard at module level.
"""
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
import platform
import sys
from pathlib import Path

GUARD_DIR = Path(__file__).resolve().parent
SPEC_FILE = GUARD_DIR / "native.json"
NAME = "aegis_native"
RETRY_SECONDS = 600                  # a failed automatic download: tried again after 10 minutes (installs ask meanwhile)


class NativeMissing(ImportError):
    """No usable aegis_native for this machine; the message says why and what to do, `short` the reason in a few words
    (for the hook's one-line popup)."""

    def __init__(self, msg: str, short: str = ""):
        super().__init__(msg)
        self.short = short


def system() -> str:
    """This machine's key in native.json: linux-x86_64, linux-aarch64, darwin-arm64, darwin-x86_64, win32-amd64.
    A Linux without glibc (musl, e.g. Alpine) gets its own key, which native.json does not list."""
    m = platform.machine().lower()
    m = {"amd64": "x86_64", "x64": "x86_64", "arm64": "aarch64" if sys.platform.startswith("linux") else "arm64"}.get(m, m)
    if sys.platform.startswith("linux"):
        libc = platform.libc_ver()[0] or "unknown-libc"
        return f"linux-{m}" if libc == "glibc" else f"linux-{m}-{libc}"
    if sys.platform == "darwin":
        return f"darwin-{'arm64' if m in ('arm64', 'aarch64') else m}"
    if sys.platform == "win32":
        return "win32-amd64" if m == "x86_64" else f"win32-{m}"
    return f"{sys.platform}-{m}"


def spec() -> dict:
    return json.loads(SPEC_FILE.read_text())


def entry(s: dict | None = None) -> dict | None:
    """native.json's build for this machine, or None when there is none (not listed, or listed without a hash yet)."""
    try:
        e = ((s if s is not None else spec()).get("files") or {}).get(system())
    except (OSError, ValueError):
        return None
    return e if isinstance(e, dict) and e.get("file") and e.get("sha256") else None


def native_dir() -> Path:
    """Where the downloaded module is kept (the parent of models/, as for the ML files)."""
    try:
        import switches                                  # the guard's settings (AEGIS_NATIVE_DIR)
        d = switches.get("AEGIS_NATIVE_DIR")
    except ImportError:                                  # used on its own, outside the guard folder
        d = os.environ.get("AEGIS_NATIVE_DIR")
    return Path(d) if d else Path.home() / ".aegis" / "native"


def local_build() -> Path | None:
    """A module built in this checkout (development), or None (a release: guard/ has none)."""
    for f in sorted(GUARD_DIR.glob(NAME + ".*")):
        if f.suffix in (".so", ".pyd") and f.is_file():
            return f
    return None


def downloaded(check: bool = True) -> Path | None:
    """The downloaded file for this machine, when it is there and (check) its SHA-256 matches native.json."""
    e = entry()
    if e is None:
        return None
    f = native_dir() / "models" / e["file"]
    if f.is_symlink() or not f.is_file():
        return None
    if check:
        import hashlib
        h = hashlib.sha256()
        with open(f, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
        if h.hexdigest() != e["sha256"]:
            return None
    return f


_PATH: Path | None = None


def path() -> Path | None:
    """The file the module was loaded from (for cache keys), None before load()."""
    mod = sys.modules.get(NAME)
    f = getattr(mod, "__file__", None)
    return Path(f) if f else _PATH


def _load_file(f: Path):
    loader = importlib.machinery.ExtensionFileLoader(NAME, str(f))
    sp = importlib.util.spec_from_file_location(NAME, str(f), loader=loader)
    mod = importlib.util.module_from_spec(sp)
    sys.modules[NAME] = mod
    try:
        loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(NAME, None)
        raise
    return mod


def load(download: bool = True):
    """The aegis_native module: already loaded, built in this checkout, or the checked download (fetched now when
    missing and `download`). NativeMissing otherwise."""
    global _PATH
    mod = sys.modules.get(NAME)
    if mod is not None:
        return mod
    lb = local_build()
    if lb is not None:
        _PATH = lb
        return _load_file(lb)
    s = spec()
    e = entry(s)
    if e is None:
        listed = sorted(k for k, v in (s.get("files") or {}).items() if isinstance(v, dict) and v.get("sha256"))
        raise NativeMissing(f"the guard's compiled part (aegis_native) has no build for this system ({system()}), so "
                            f"installs cannot be checked. Built for: {', '.join(listed) or 'none yet'}",
                            short=f"no build for {system()}")
    f = downloaded()
    if f is None and download:
        import ml_install                                # the ML files' download and hash check, group "native"
        why = ml_install.auto_install(native_dir(), group="native")
        f = downloaded()
        if f is None:
            why = why or "SHA-256 differs from native.json"
            short = ("its SHA-256 differs from native.json" if "SHA-256 differs" in why else
                     "not found on the release (404)" if "404" in why else
                     "a download is already running" if "another check" in why else
                     "no network" if "URLError" in why or "timed out" in why else "the download failed")
            # what to do first: the hook's popup keeps only the start of this text
            raise NativeMissing(f"the guard's compiled part (aegis_native) for {system()} could not be downloaded "
                                f"({short}), so installs cannot be checked. Run guard_cli.py native-install, or it is "
                                f"tried again in {RETRY_SECONDS // 60} minutes. [{why}]", short="download failed: " + ("SHA-256 mismatch" if "SHA-256" in short else short))
    if f is None:
        raise NativeMissing(f"the guard's compiled part (aegis_native) is not downloaded for {system()} yet: run "
                            f"guard_cli.py native-install", short="not downloaded yet")
    _PATH = f
    try:
        return _load_file(f)
    except ImportError as err:
        raise NativeMissing(f"the guard's compiled part (aegis_native) for {system()} could not be loaded, so installs "
                            f"cannot be checked. [{err}]", short="could not be loaded")
