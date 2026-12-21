"""
AegisPilot - scanning several packages of one install command in separate processes.

scan_engine.scan_packages runs the packages on threads. Static analysis is CPU work, and Python threads share one CPU
(GIL), so big packages barely gain. Measured on a 2-core server, single-shot like the hook (process start
included, ML off):

                    threads    forkserver   fork
    1 package        0.80s       0.97s      0.83s
    10 small        ~2.1s       ~2.2s      ~2.2s
    6 big            4.1s        3.1s       2.8s

So: processes when a command has PROCESS_MIN_PACKAGES or more, through "forkserver" (a clean server process forks
the workers; plain fork is faster but unsafe here - the hook already runs a deadline watchdog and the Profile thread,
and forking a process that has threads can deadlock the child). Processes also let a scan stuck past the budget be
killed, which threads cannot be. The dependency stage (checks/pypi.py) uses this too: a dependency tree is where most
of the packages of a command are.

ML on is no reason to stay on threads any more: the models load from their .npz cache in a fraction of a second
(ml/models.json), and the ML feature readers share one machine-wide pool of worker slots (ml/workers.py).

Kept on threads (scan_engine.scan_packages): fewer packages, AEGIS_SCAN_PROCESSES=0, or any failure to start the pool.
Verdicts are the same either way (measured: identical).

Workers: the CPUs this process may use (ml/workers.usable_cpus) minus one, between MIN_WORKERS and MAX_WORKERS. Each
worker lowers its own priority (WORKER_NICE), so the person's other programs get the CPU first.
"""
from __future__ import annotations

import os
import threading
import time

PROCESS_MIN_PACKAGES = 3
MIN_WORKERS = 2
MAX_WORKERS = 4                 # owner's decision 2026-12-15: 8 workers, each with its ML helper, used 50-125 CPU-seconds per npm install
WORKER_NICE = 5
_MAIN_LOCK = threading.Lock()   # two checks of a command may start their workers at the same moment


def default_workers() -> int:
    try:
        from ml.workers import usable_cpus
    except ImportError:
        try:
            from workers import usable_cpus
        except ImportError:
            usable_cpus = lambda: os.cpu_count() or 1      # noqa: E731
    return max(MIN_WORKERS, min(MAX_WORKERS, usable_cpus() - 1))


def _scan_one(item, project_dir=None, diff=False, osv=None):
    """One package in a worker process. With the command's project folder it reads and adds to the same verdict cache
    as the parent (verdict_cache merges what parallel writers add); osv: the parent's batch answer for it."""
    import scan_engine
    scan_engine.load_osv_batch(osv)
    name, version, *eco = item
    try:
        os.nice(WORKER_NICE)
    except (AttributeError, OSError):
        pass
    cache = None
    if project_dir:
        try:
            import verdict_cache as cache
            cache.begin(project_dir)
        except Exception:
            cache = None
    try:
        return scan_engine.scan_item_diff(item) if diff else scan_engine.scan_item(item)
    except Exception as e:                        # a crash is a finding, not a pass (same as the thread path)
        f = scan_engine.ScanFeatures(name=name, version=version, fetch_error=f"scan error: {e}", ecosystem=(eco or ["pypi"])[0])
        return scan_engine.Verdict("NEEDS_HUMAN_REVIEW", 0.5, [f"scan error: {e}"], f)
    finally:
        if cache is not None:
            cache.end()


def _replaced_scanner(scan_engine) -> bool:
    """A replaced scan_package / scan_npm_package (tests, patches) exists in this process only: threads use it."""
    used = [getattr(scan_engine, f, None) for f in ("scan_package", "scan_npm_package")] + list(scan_engine.ECOSYSTEM_SCANNERS.values())
    return any(getattr(f, "__module__", "scan_engine") != "scan_engine" for f in used)


def _use_processes(items) -> bool:
    return len(items) >= PROCESS_MIN_PACKAGES and os.environ.get("AEGIS_SCAN_PROCESSES", "1") != "0"


def scan_packages(items, budget: float | None = None, workers: int | None = None, diff=None):
    """diff: the items (name, version) also compared with their previous release in the same worker (vdiff_run), or None."""
    import scan_engine
    budget = scan_engine.SCAN_BUDGET_SECONDS if budget is None else budget
    workers = default_workers() if workers is None else workers
    if getattr(scan_engine.scan_packages, "__module__", "scan_engine") != "scan_engine":
        return scan_engine.scan_packages(items, budget=budget)      # a replaced scan_packages (tests, patches) is used as is
    if not _use_processes(items) or _replaced_scanner(scan_engine):
        return scan_engine.scan_packages(items, budget=budget, workers=workers, diff=diff)
    try:
        import multiprocessing as mp
        from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
        ctx = mp.get_context("forkserver")
        ctx.set_forkserver_preload(["scan_engine", "scan_parallel"])
        ex = ProcessPoolExecutor(max(1, min(workers, len(items))), mp_context=ctx)
    except Exception:
        return scan_engine.scan_packages(items, budget=budget, workers=workers, diff=diff)
    started = time.monotonic()
    futures = []
    try:
        # forkserver children re-import the main script by path; a caller without an `if __name__ == "__main__"` guard
        # (found in our own test) would then fail in every child. Hiding the path while the workers start makes
        # multiprocessing treat __main__ like an interactive session and skip that import; it is restored right after.
        import sys
        with _MAIN_LOCK:
            main = sys.modules.get("__main__")
            main_file = getattr(main, "__file__", None)
            try:
                if main_file is not None:
                    del main.__file__
                project_dir = None
                try:
                    import verdict_cache
                    project_dir = verdict_cache.current_dir()
                except Exception:
                    pass
                futures = [ex.submit(_scan_one, item, project_dir, bool(diff) and tuple(item[:2]) in diff,
                                     scan_engine.osv_batch_for([item])) for item in items]
            finally:
                if main_file is not None:
                    main.__file__ = main_file
        # wait piece by piece: a BLOCK here, or the command's stop from another check, ends the wait - the command is
        # refused either way, and the packages not finished are REVIEWs that say so (scan_engine.COMMAND_STOP)
        pending, stopped = set(futures), False
        while pending:
            left = budget - (time.monotonic() - started)
            if left <= 0:
                break
            done, pending = wait(pending, timeout=min(left, 0.5), return_when=FIRST_COMPLETED)
            for fut in done:
                try:
                    if fut.exception() is None and fut.result().verdict == "BLOCK":
                        scan_engine.command_blocked()
                except Exception:
                    pass
            if scan_engine.COMMAND_STOP.is_set():
                stopped = True
                break
        out = []
        for (name, version, *eco), fut in zip(items, futures):
            eco = (eco or ["pypi"])[0]
            if fut.done() and not fut.cancelled() and fut.exception() is None:
                out.append(fut.result())
            elif stopped and not fut.done():
                out.append(scan_engine._command_stopped(scan_engine.ScanFeatures(name=name, version=version, ecosystem=eco)))
            elif fut.done() and fut.exception() is not None:
                e = fut.exception()
                f = scan_engine.ScanFeatures(name=name, version=version, fetch_error=f"scan error: {e}", ecosystem=eco)
                out.append(scan_engine.Verdict("NEEDS_HUMAN_REVIEW", 0.5, [f"scan error: {e}"], f))
            else:
                f = scan_engine.ScanFeatures(name=name, version=version, fetch_error=f"scan timed out ({budget:.0f}s)", ecosystem=eco)
                out.append(scan_engine.Verdict("NEEDS_HUMAN_REVIEW", 0.5, [f"scan timed out ({budget:.0f}s) - not checked"], f))
        return out
    finally:
        for fut in futures:
            fut.cancel()
        procs = list(getattr(ex, "_processes", {}).values())
        ex.shutdown(wait=False, cancel_futures=True)
        for p in procs:                           # a scan stuck past the budget is ended, not left running
            try:
                if p.is_alive():
                    p.terminate()
            except Exception:
                pass
