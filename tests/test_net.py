"""Retries inside the guard (guard/net.py): a dropped connection or a 429 / 5xx is tried again with a pause; a timeout and
any other HTTP error are not. run: python3 tests/test_net.py"""
import socket
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "guard"))
import net  # noqa: E402


def run(errors):
    """net.urlopen against a fake urlopen that raises `errors` in turn, then answers 'ok'; returns (result, calls, pauses)."""
    calls, pauses = [], []

    def fake(req, timeout=None):
        calls.append(req)
        if len(calls) <= len(errors):
            raise errors[len(calls) - 1]
        return "ok"
    keep = urllib.request.urlopen
    urllib.request.urlopen = fake
    try:
        try:
            out = net.urlopen("https://x.example/", sleep=pauses.append)
        except Exception as e:
            out = e
    finally:
        urllib.request.urlopen = keep
    return out, len(calls), pauses


def http(code):
    return urllib.error.HTTPError("https://x.example/", code, "x", {}, None)


out, n, p = run([urllib.error.URLError(ConnectionRefusedError()), http(503)])
assert out == "ok" and n == 3 and p == [1.0, 3.0], (out, n, p)                  # passes on the third try
out, n, p = run([http(429)] * 3)
assert isinstance(out, urllib.error.HTTPError) and n == 3, (out, n)              # still failing: the error is raised
out, n, p = run([urllib.error.URLError(socket.timeout("timed out"))])
assert isinstance(out, urllib.error.URLError) and n == 1 and p == [], (out, n)   # a timeout: no retry
out, n, p = run([TimeoutError("timed out")])
assert n == 1, n
out, n, p = run([http(404)])
assert isinstance(out, urllib.error.HTTPError) and n == 1, (out, n)              # not there: no retry
assert net.retryable(http(502)) and not net.retryable(http(403))


# ---- connections kept open to the registries and OSV (net._open_kept), against fake connections ----
class FakeResp:
    def __init__(self, status, body=b"", will_close=False):
        self.status, self.reason, self.headers = status, "x", {"Location": "https://pypi.org/elsewhere"}
        self._body, self._closed, self.will_close = body, False, will_close

    def read(self, n=None):
        out, self._body = (self._body, b"") if n is None else (self._body[:n], self._body[n:])
        if not self._body:
            self._closed = True
        return out

    def isclosed(self):
        return self._closed

    def close(self):
        self._closed = True


class FakeConn:
    made, answers = [], []

    def __init__(self, host, timeout=None, context=None):
        self.host, self.timeout, self.sock, self.closed, self.sent = host, timeout, None, False, []
        FakeConn.made.append(self)

    def request(self, method, sel, body=None, headers=None):
        self.sent.append((method, sel, body, dict(headers or {})))
        a = FakeConn.answers.pop(0)
        if isinstance(a, BaseException):
            raise a
        self._next = a

    def getresponse(self):
        return self._next

    def close(self):
        self.closed = True


def kept(answers, url="https://api.osv.dev/v1/query"):
    """net.urlopen with fake connections; returns (body or error, connections made)."""
    FakeConn.made, FakeConn.answers = [], list(answers)
    keep_conn, keep_open = net.http.client.HTTPSConnection, urllib.request.urlopen
    net.http.client.HTTPSConnection = FakeConn
    urllib.request.urlopen = net._URLLIB_OPEN = lambda req, timeout=None: "urllib"
    try:
        try:
            r = net.urlopen(url, sleep=lambda s: None)
            out = r.read() if hasattr(r, "read") else r
            if hasattr(r, "close"):
                r.close()
        except Exception as e:
            out = e
    finally:
        net.http.client.HTTPSConnection, urllib.request.urlopen = keep_conn, keep_open
        net._URLLIB_OPEN = keep_open
    return out, FakeConn.made


net._IDLE.clear()
net._PROXIED = False
out, made = kept([FakeResp(200, b"a")])
assert out == b"a" and len(made) == 1 and not made[0].closed, (out, made)        # read to the end: kept
first = made[0]
out, made = kept([FakeResp(200, b"b")])
assert out == b"b" and made == [] and len(first.sent) == 2, (out, made)          # the next request reuses it
net._IDLE["api.osv.dev"] = [first]
out, made = kept([ConnectionResetError(), FakeResp(200, b"c")])
assert out == b"c" and len(made) == 1 and first.closed, (out, made)               # closed while idle: once more, new
net._IDLE.clear()
out, made = kept([FakeResp(404, b"no")])
assert isinstance(out, urllib.error.HTTPError) and out.code == 404 and out.read() == b"no", out
assert net._IDLE["api.osv.dev"] == made                                            # an error body read: still kept
net._IDLE.clear()
out, made = kept([FakeResp(503), FakeResp(503), FakeResp(200, b"ok")])
assert out == b"ok", out                                                           # 5xx: retried as before
net._IDLE.clear()
out, made = kept([ConnectionRefusedError()] * 3)
assert isinstance(out, urllib.error.URLError), out                                 # a new one failing: as urllib's, retried
net._IDLE.clear()
out, made = kept([FakeResp(301)])
assert out == "urllib" and made[0].closed, out                                     # a redirect: urllib follows it
out, made = kept([], url="https://example.org/x")
assert out == "urllib" and made == [], out                                         # another host: urllib
net._PROXIED = True
out, made = kept([], url="https://pypi.org/pypi/x/json")
assert out == "urllib" and made == [], out                                         # a proxy: urllib
net._PROXIED = False
keep_open = urllib.request.urlopen
urllib.request.urlopen = lambda req, timeout=None: "replaced"
try:
    assert net.urlopen("https://api.osv.dev/v1/query") == "replaced"                # urlopen replaced: it is used
finally:
    urllib.request.urlopen = keep_open
out, made = kept([FakeResp(200, b"abcdef", will_close=True)])
assert made[0].closed and not net._IDLE.get("api.osv.dev"), made                  # the server closes it: not kept
net._IDLE.clear()
FakeConn.made, FakeConn.answers = [], [FakeResp(200, b"0123456789")]
keep = net.http.client.HTTPSConnection
net.http.client.HTTPSConnection = FakeConn
try:
    with net.urlopen("https://registry.npmjs.org/a/-/a-1.tgz") as r:
        r.read(3)                                                                  # left part way (a stopped download)
finally:
    net.http.client.HTTPSConnection = keep
assert FakeConn.made[0].closed and not net._IDLE.get("registry.npmjs.org"), FakeConn.made
req = urllib.request.Request("https://api.osv.dev/v1/query", data=b"{}", headers={"Content-Type": "application/json"},
                             method="POST")
out, made = kept([FakeResp(200, b"{}")], url=req)
method, sel, body, headers = made[0].sent[0]
assert (method, sel, body, headers["Content-type"]) == ("POST", "/v1/query", b"{}", "application/json"), made[0].sent
net._IDLE.clear()
net._PROXIED = None
print("net: all cases passed")
