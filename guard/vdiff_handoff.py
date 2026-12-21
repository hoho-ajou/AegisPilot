"""
AegisPilot - the scan's copy of a release, handed to version_diff.

The hook compares each named package with its previous release (version_diff.check, npm_version_diff.check) beside the
scan. Both read the same file of this release (sources/pypi.fetch: pip's choice), so instead of a second download and
unpacking, the scan hands over the code it unpacked (version_diff.code_of of its files) while version_diff downloads
only the previous release. Only for scans in this process (scan_parallel: threads); scans in worker processes, and a
scan that ends without reading the file (the verdict cache, a stop, an error), leave version_diff to download it.

expect() before the scans start, offer() from the scan once the file is unpacked, done() when a scan ends,
release_all() once the command's scans are over: a waiting version_diff never waits past that.
"""
from __future__ import annotations

import threading

_LOCK = threading.Lock()
_SLOTS: dict[tuple, dict] = {}


def expect(name: str, version: str | None) -> dict:
    """The slot the scan of (name, version) fills; version_diff waits on it (wait())."""
    with _LOCK:
        return _SLOTS.setdefault((name, version), {"ev": threading.Event(), "code": None, "th": None})


def offer(name: str, version: str | None, files, code_of=None) -> None:
    """From the scan, once the release file is unpacked: the code is read on a thread of its own (the analysis goes
    on); the scan joins it (join()) before its temporary folder goes. code_of: npm_version_diff's for an npm release
    (its slots are named "npm:<name>")."""
    with _LOCK:
        slot = _SLOTS.get((name, version))
        if slot is None or slot["ev"].is_set() or slot["th"] is not None:
            return

        def read():
            try:
                read_code = code_of
                if read_code is None:
                    from version_diff import code_of as read_code
                slot["code"] = read_code(list(files)) if files else {}
            except Exception:                              # noqa: BLE001 - version_diff downloads it itself
                slot["code"] = None
            finally:
                slot["ev"].set()
        slot["th"] = th = threading.Thread(target=read, daemon=True)
    th.start()


def join(name: str, version: str | None) -> None:
    """Before the scan removes its files: the reading of them is over."""
    slot = _SLOTS.get((name, version))
    th = slot and slot.get("th")
    if th is not None:
        th.join()


def done(name: str, version: str | None) -> None:
    """The scan of (name, version) is over: a slot it did not fill is closed (version_diff downloads the file)."""
    slot = _SLOTS.get((name, version))
    if slot is not None and slot.get("th") is None:
        slot["ev"].set()


def drop(slot: dict) -> None:
    """version_diff is over (or found the comparison in its cache): a scan that has not offered yet reads nothing."""
    with _LOCK:
        if slot.get("th") is None:
            slot["ev"].set()


def release_all() -> None:
    """The command's scans are over: every slot is closed and forgotten."""
    with _LOCK:
        for slot in _SLOTS.values():
            if slot.get("th") is None:
                slot["ev"].set()
        _SLOTS.clear()


def forget(name: str, version: str | None, slot: dict) -> None:
    """A comparison of this release is over: its slot (the release's code) is not kept for the rest of the command."""
    with _LOCK:
        if _SLOTS.get((name, version)) is slot:
            del _SLOTS[(name, version)]
        if slot.get("th") is None or not slot["th"].is_alive():
            slot["code"] = None
        slot["ev"].set()


def wait(slot: dict):
    """The scan's code of the release (version_diff.code_of), or None: version_diff downloads it."""
    slot["ev"].wait()
    return slot["code"]
