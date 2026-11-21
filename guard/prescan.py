"""
AegisPilot - checking a project's dependencies before the install command comes (on by default; AEGIS_PRESCAN=0 turns
it off, and it is off with the verdict cache, AEGIS_CACHE=0).

An agent usually edits requirements.txt / pyproject.toml / package.json first and runs the install a little later. The
PostToolUse hook (hooks/posttooluse_prescan.py) starts this in the background the moment such a file is written: it
runs the same checks the install command will get, on the install command that file implies, and keeps only what the
checks leave in the verdict cache (verdict_cache.py), each scan written as soon as it is done. No decision is made,
recorded or shown here. When the install comes, its own check runs as always: a check of the same project still running
is stopped first (stop_running), and the install takes what it finished from the cache and scans the rest itself. So
an install is never slower for this than without it, and faster by whatever was done before it came.

One run per project at a time: a file written while one runs marks the project to be checked again once it ends.
"""
from __future__ import annotations

import hashlib
import os
import sys
import time
from pathlib import Path

DEPS_BUDGET_SCALE = 5.0          # the dependency stage's time budget here (nobody waits): unfinished scans are not kept
REQUIREMENTS_HINTS = ("requirements", "constraints")
PROJECT_FILES = {"pyproject.toml", "setup.cfg", "Pipfile", "Pipfile.lock", "uv.lock", "poetry.lock", "pdm.lock"}
NPM_FILES = {"package.json", "package-lock.json"}


def enabled() -> bool:
    import switches
    return switches.get("AEGIS_PRESCAN", "1") != "0" and switches.get("AEGIS_CACHE", "1") != "0"


def command_for(file_path: str) -> tuple[str, str] | None:
    """(working folder, install command) the written file implies, None for any other file."""
    p = Path(file_path)
    name = p.name
    if name in NPM_FILES:
        return str(p.parent), "npm install"
    if name in PROJECT_FILES:
        return str(p.parent), "pip install ."
    low = name.lower()
    if low.endswith((".txt", ".in")) and any(h in low for h in REQUIREMENTS_HINTS):
        return str(p.parent), f"pip install -r {name}"
    return None


def _lock_path(project_dir: str) -> Path:
    key = hashlib.sha256(os.path.realpath(project_dir).encode()).hexdigest()[:16]
    return Path.home() / ".aegis" / "cache" / f"prescan-{key}.lock"


def _open_lock(project_dir: str) -> int | None:
    try:
        import safe_write
        safe_write.real_dir(Path.home() / ".aegis", Path("cache"))
        return os.open(str(_lock_path(project_dir)), os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except (ImportError, OSError):
        return None


def stop_running(project_dir: str, wait: float = 2.0) -> bool:
    """Stop a check of this project started by an edit, if one runs (the install's own check takes over). True if one
    was stopped."""
    if not project_dir or not _lock_path(project_dir).exists():
        return False
    try:
        import fcntl
        import signal
    except ImportError:
        return False
    fd = _open_lock(project_dir)
    if fd is None:
        return False
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            return False                                 # none running
        except OSError:
            pass
        try:
            pid = int(os.pread(fd, 32, 0).decode().strip() or 0)
            cmd = Path(f"/proc/{pid}/cmdline").read_bytes() if Path(f"/proc/{pid}").exists() else b"prescan"
        except (ValueError, OSError):
            return False
        if pid <= 1 or b"prescan" not in cmd:           # only our own background check
            return False
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            return False
        t0 = time.monotonic()
        while time.monotonic() - t0 < wait:              # its lock goes with it
            try:
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                break
            except OSError:
                time.sleep(0.05)
        return True
    finally:
        os.close(fd)


def _run_once(project_dir: str, cwd: str, command: str) -> None:
    import checks
    import guard_core
    import scan_engine
    import verdict_cache
    from install_parse import parse_install_command
    parsed = parse_install_command(command, cwd, env=dict(os.environ))
    if not checks.wanted(parsed):
        return
    import transitive
    transitive.BUDGET_SCALE = DEPS_BUDGET_SCALE        # this process only checks; it exits after
    scan_engine.command_begin()
    verdict_cache.begin(project_dir)
    verdict_cache.WRITE_THROUGH = True                   # each scan reaches the file at once: an install may stop this
    try:
        ctx = checks.Context(parsed, project_dir, lambda items: guard_core.scan_packages(items),
                             time.monotonic() + guard_core.CHECKS_BUDGET_SECONDS)
        checks.run_all(ctx)                              # the outcome is not used: only the cache it fills
    finally:
        verdict_cache.end()
        scan_engine.command_end()


def run(project_dir: str, file_path: str) -> int:
    """The background check for one written file (guard_cli.py prescan). Never raises; 0 always."""
    try:
        if not enabled():
            return 0
        target = command_for(file_path)
        if target is None:
            return 0
        import fcntl
        fd = _open_lock(project_dir)
        if fd is None:
            return 0
        pending = _lock_path(project_dir).with_suffix(".pending")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            pending.write_text(file_path)                # one is running: it checks again when it ends
            os.close(fd)
            return 0
        os.ftruncate(fd, 0)
        os.pwrite(fd, str(os.getpid()).encode(), 0)      # for stop_running
        try:
            while True:
                pending.unlink(missing_ok=True)
                cwd, command = target
                _run_once(project_dir, cwd, command)
                if not pending.exists():
                    break
                target = command_for(pending.read_text().strip()) or target
        finally:
            os.close(fd)
    except Exception:
        pass
    return 0


def main(argv: list[str]) -> int:
    """guard_cli.py prescan --project <dir> <written file>"""
    if len(argv) != 3 or argv[0] != "--project":
        print("usage: guard_cli.py prescan --project <dir> <written file>", file=sys.stderr)
        return 2
    return run(argv[1], argv[2])
