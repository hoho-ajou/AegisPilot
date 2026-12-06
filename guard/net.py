"""
AegisPilot - one way to open a URL, with retries for failures that are likely to pass.

A dropped connection, a TLS error or a registry that answers 429 / 5xx is retried here, with a pause between tries, so
the agent and the person are never told to "try again". A timeout is not retried (a slow server would only make the
person wait twice as long), nor is any other HTTP error (404 means the thing is not there). What still fails after the
last try is raised as before, and the caller records "could not check because ...".
"""
from __future__ import annotations

import http.client
import io
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.request

ATTEMPTS = 3                    # tries in all
PAUSES = (1.0, 3.0)             # seconds before the 2nd and the 3rd try
MAX_RETRY_AFTER = 5.0           # a registry's Retry-After is honored up to this


def _is_timeout(err: BaseException) -> bool:
    reason = getattr(err, "reason", err)
    return isinstance(reason, (socket.timeout, TimeoutError)) or "timed out" in str(reason).lower()


def retryable(err: BaseException) -> bool:
    """A failure worth another try: 429 / 5xx, a refused or dropped connection, a TLS error. Never a timeout."""
    if _is_timeout(err):
        return False
    if isinstance(err, urllib.error.HTTPError):
        return err.code == 429 or err.code >= 500
    return isinstance(err, (urllib.error.URLError, ConnectionError, ssl.SSLError))


# ---- connections kept open between requests to the registries and OSV ----
# urllib opens a new TCP + TLS connection for every request and closes it after (about 150 ms to OSV, 100 ms to PyPI
# each time); one command makes dozens to hundreds of requests to the same few hosts (the dependency walk most). Those
# hosts are asked over connections kept open here instead. Anything else - another host, a proxy set for the process,
# a redirect, urllib.request.urlopen replaced in this process (a test, an embedding program) - goes through urllib
# as before.
KEEP_ALIVE = True
KEEP_HOSTS = frozenset({"pypi.org", "files.pythonhosted.org", "api.osv.dev", "registry.npmjs.org"})
MAX_IDLE = 8                    # open connections kept per host
_IDLE: dict[str, list] = {}
_IDLE_LOCK = threading.Lock()
_PROXIED: bool | None = None
_CTX: ssl.SSLContext | None = None
_URLLIB_OPEN = urllib.request.urlopen


def _proxied() -> bool:
    global _PROXIED
    if _PROXIED is None:
        try:
            p = urllib.request.getproxies()
            _PROXIED = bool(p.get("https") or p.get("all"))
        except Exception:                   # noqa: BLE001 - unsure: leave it to urllib
            _PROXIED = True
    return _PROXIED


def _context() -> ssl.SSLContext:
    global _CTX
    with _IDLE_LOCK:
        if _CTX is None:
            _CTX = ssl.create_default_context()       # what urllib uses
        return _CTX


def _idle(host: str, timeout: float):
    """An idle kept connection to host, or None."""
    with _IDLE_LOCK:
        idle = _IDLE.get(host)
        c = idle.pop() if idle else None
    if c is not None:
        c.timeout = timeout
        if c.sock is not None:
            c.sock.settimeout(timeout)
    return c


def _give_back(host: str, c) -> None:
    with _IDLE_LOCK:
        idle = _IDLE.setdefault(host, [])
        if len(idle) < MAX_IDLE:
            idle.append(c)
            return
    c.close()


class _Kept:
    """The response, as urllib's is used here (read, status, headers, with); its connection goes back to the pool when
    the body was read to the end, and is closed otherwise."""

    def __init__(self, host, conn, resp, url):
        self._host, self._conn, self._resp, self.url = host, conn, resp, url
        self.status = self.code = resp.status
        self.headers = resp.headers
        self.reason = resp.reason

    def read(self, *a):
        return self._resp.read(*a)

    def getcode(self):
        return self.status

    def geturl(self):
        return self.url

    def info(self):
        return self.headers

    def close(self):
        conn, self._conn = self._conn, None
        if conn is None:
            return
        if self._resp.isclosed() and not self._resp.will_close:
            _give_back(self._host, conn)
        else:
            self._resp.close()
            conn.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def __del__(self):
        try:
            if self._conn is not None:
                self._conn.close()
        except Exception:                   # noqa: BLE001
            pass


_STALE = (http.client.RemoteDisconnected, http.client.BadStatusLine, ConnectionResetError, BrokenPipeError,
          ConnectionAbortedError)


def _open_kept(req, timeout: float):
    """The response over a kept connection, or None: urllib opens this one (not a kept host, a proxy, a redirect)."""
    if not KEEP_ALIVE or urllib.request.urlopen is not _URLLIB_OPEN:
        return None
    if isinstance(req, str):
        req = urllib.request.Request(req)
    if req.type != "https" or req.host not in KEEP_HOSTS or _proxied():
        return None
    data = req.data
    if data is not None and not isinstance(data, (bytes, bytearray)):
        return None
    headers = {k.capitalize(): v for k, v in req.header_items()}
    headers.setdefault("User-agent", "Python-urllib/%d.%d" % sys.version_info[:2])
    if data is not None:
        headers.setdefault("Content-type", "application/x-www-form-urlencoded")
    method = req.get_method()
    conn = _idle(req.host, timeout)
    reused = conn is not None
    while True:
        if conn is None:
            conn = http.client.HTTPSConnection(req.host, timeout=timeout, context=_context())
        try:
            conn.request(method, req.selector or "/", body=data, headers=headers)
            resp = conn.getresponse()
        except _STALE as err:
            conn.close()
            if reused:                      # the server closed it while idle: once more on a new one
                conn, reused = None, False
                continue
            raise urllib.error.URLError(err) from err
        except OSError as err:              # as urllib gives it: connection refused, TLS error, timeout
            conn.close()
            raise urllib.error.URLError(err) from err
        except BaseException:
            conn.close()
            raise
        break
    if 300 <= resp.status < 400:            # a redirect: urllib follows it
        resp.close()
        conn.close()
        return None
    kept = _Kept(req.host, conn, resp, req.full_url)
    if resp.status >= 400:
        body = resp.read()
        kept.close()
        raise urllib.error.HTTPError(req.full_url, resp.status, resp.reason, resp.headers, io.BytesIO(body))
    return kept


def urlopen(req, timeout: float = 15, attempts: int = ATTEMPTS, sleep=time.sleep):
    """urllib.request.urlopen with the retries above; the response (or the last error) as urlopen gives it."""
    for i in range(attempts):
        try:
            kept = _open_kept(req, timeout)
            if kept is not None:
                return kept
            return urllib.request.urlopen(req, timeout=timeout)
        except Exception as err:            # noqa: BLE001 - re-raised unless worth another try
            if i == attempts - 1 or not retryable(err):
                raise
            pause = PAUSES[min(i, len(PAUSES) - 1)]
            if isinstance(err, urllib.error.HTTPError):
                try:
                    pause = max(pause, min(MAX_RETRY_AFTER, float(err.headers.get("Retry-After") or 0)))
                except (TypeError, ValueError):
                    pass
            sleep(pause)
    raise RuntimeError("unreachable")


class Stopped(Exception):
    """A download given up on purpose: the stop signal was set (OSV lists the release as malicious)."""


READ_CHUNK = 1 << 20


def read_capped(resp, limit: int, stop=None, chunk: int = READ_CHUNK) -> bytes:
    """resp.read(limit) in pieces of `chunk` bytes, checking `stop` (a threading.Event) before each: a download that
    is no longer needed ends within one piece. Raises Stopped then."""
    buf = bytearray()
    while len(buf) < limit:
        if stop is not None and stop.is_set():
            raise Stopped("download stopped: OSV lists this release as malicious")
        part = resp.read(min(chunk, limit - len(buf)))
        if not part:
            break
        buf += part
    return bytes(buf)
