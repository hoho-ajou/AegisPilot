"""How many worker processes the ML feature readers may use, shared by every guard process on this machine.

usable_cpus(): the CPUs this process may run on (affinity and a container's CPU quota, not just the machine's count).
claim(n): up to n slots of a machine-wide pool (usable CPUs - 1, at most MAX_WORKERS), held as file locks in
~/.aegis/run/ml-slots until the returned object is closed or the process ends; an install of several large packages
shares the pool instead of starting MAX_WORKERS workers each. Workers lower their own priority (WORKER_NICE), so other
programs on the machine get the CPU first. Where locks or fork are missing, nothing is claimed and the caller reads the
files itself (the same features).
"""
import os
from pathlib import Path

MAX_WORKERS = 4
WORKER_NICE = 5


def _quota_cpus():
    """A cgroup CPU limit (containers), rounded up; None without one."""
    try:                                                        # cgroup v2
        quota, period = Path("/sys/fs/cgroup/cpu.max").read_text().split()[:2]
        if quota != "max":
            return max(1, -(-int(quota) // int(period)))
    except (OSError, ValueError):
        pass
    try:                                                        # cgroup v1
        quota = int(Path("/sys/fs/cgroup/cpu/cpu.cfs_quota_us").read_text())
        period = int(Path("/sys/fs/cgroup/cpu/cpu.cfs_period_us").read_text())
        if quota > 0 and period > 0:
            return max(1, -(-quota // period))
    except (OSError, ValueError):
        pass
    return None


def usable_cpus() -> int:
    n = None
    if hasattr(os, "process_cpu_count"):                        # 3.13+: the affinity mask
        n = os.process_cpu_count()
    elif hasattr(os, "sched_getaffinity"):
        try:
            n = len(os.sched_getaffinity(0))
        except OSError:
            n = None
    n = n or os.cpu_count() or 1
    q = _quota_cpus()
    return min(n, q) if q else n


def pool_size() -> int:
    return max(0, min(MAX_WORKERS, usable_cpus() - 1))


class Claim:
    def __init__(self, fds):
        self.fds = fds
        self.n = len(fds)

    def close(self):
        for fd in self.fds:
            try:
                os.close(fd)                                    # closing the file releases its lock
            except OSError:
                pass
        self.fds, self.n = [], 0

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def claim(want: int) -> Claim:
    """Up to `want` free slots of the pool (possibly none)."""
    size = min(want, pool_size())
    if size < 2:
        return Claim([])
    try:
        import fcntl
        d = Path.home() / ".aegis" / "run" / "ml-slots"
        d.mkdir(parents=True, exist_ok=True)
    except (ImportError, OSError):
        return Claim([])
    fds = []
    for i in range(pool_size()):
        if len(fds) >= size:
            break
        try:
            fd = os.open(d / f"slot-{i}", os.O_RDWR | os.O_CREAT, 0o600)
        except OSError:
            continue
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fds.append(fd)
        except OSError:
            os.close(fd)
    c = Claim(fds)
    if c.n < 2:                                                 # one worker is no split: give the slot back
        c.close()
    return c


def lower_priority():
    try:
        os.nice(WORKER_NICE)
    except (AttributeError, OSError):
        pass


def _child(fn, items, conn) -> None:
    lower_priority()
    try:
        conn.send([fn(item) for item in items])
    except BaseException as e:                                  # the parent reads the items itself then
        try:
            conn.send(e)
        except BaseException:
            pass
    finally:
        conn.close()
        os._exit(0)


def run_parallel(fn, items: list):
    """[fn(item) for item in items] (in some order) computed by worker processes from the shared pool, or None when no
    two slots are free, fork is missing or a worker fails; the caller then computes them itself. fn must be safe to
    run in a forked child; nothing is pickled but the results."""
    import multiprocessing as mp
    if "fork" not in mp.get_all_start_methods():
        return None
    with claim(min(MAX_WORKERS, len(items))) as slots:
        n = slots.n
        if n < 2:
            return None
        ctx = mp.get_context("fork")
        procs, conns = [], []
        try:
            for i in range(n):
                r, w = ctx.Pipe(duplex=False)
                pr = ctx.Process(target=_child, args=(fn, items[i::n], w), daemon=True)
                pr.start()
                w.close()
                procs.append(pr)
                conns.append(r)
            parts = []
            for r in conns:
                got = r.recv()                                  # EOFError when a worker died without an answer
                if not isinstance(got, list):
                    return None
                parts.extend(got)
            return parts
        except Exception:
            return None
        finally:
            for r in conns:
                r.close()
            for pr in procs:
                pr.join(5)
                if pr.is_alive():
                    pr.kill()
