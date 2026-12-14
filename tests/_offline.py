"""Import this right after guard/ is on sys.path, in a test that runs whole install checks: the result
must not depend on the network or on timing.

- Requests get canned answers: OSV knows nothing (its probe package excepted), a PyPI project has one old release
  without files or dependencies, any other host cannot be reached. A test's own server on 127.0.0.1 is asked for real.
- The guard collects the environment profile in a background thread and may still be writing <project>/.aegis/profile.json
  when the test removes its temporary folder: that removal ignores files that appear meanwhile.
"""
import functools
import io
import json
import tempfile
import urllib.error
import urllib.parse
import urllib.request

import net  # noqa: F401 - the guard's; loaded before urlopen is replaced, so that it sees the replacement

_real = urllib.request.urlopen
asked: list[str] = []                # the URLs answered here


def _osv(query: dict) -> dict:
    import post_rules
    probe = (query.get("package", {}).get("name"), query.get("version")) == tuple(post_rules.OSV_PROBE)
    return {"vulns": [{"id": "OSV-PROBE"}]} if probe else {}


def _urlopen(req, *args, **kwargs):
    url = req if isinstance(req, str) else req.full_url
    u = urllib.parse.urlsplit(url)
    if u.hostname in ("127.0.0.1", "localhost"):
        return _real(req, *args, **kwargs)
    asked.append(url)
    if u.hostname == "api.osv.dev":
        body = json.loads(req.data or b"{}")
        doc = {"results": [_osv(q) for q in body["queries"]]} if u.path.endswith("/querybatch") else _osv(body)
    elif u.hostname == "pypi.org" and u.path.startswith("/pypi/"):
        doc = {"info": {"name": u.path.split("/")[2], "version": "1", "requires_dist": None}, "releases": {}, "urls": []}
    else:
        raise urllib.error.URLError(f"offline test: {url}")
    resp = io.BytesIO(json.dumps(doc).encode())
    resp.status, resp.headers = 200, {}
    return resp


urllib.request.urlopen = _urlopen
tempfile.TemporaryDirectory = functools.partial(tempfile.TemporaryDirectory, ignore_cleanup_errors=True)
