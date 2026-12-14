"""A package's own dependency given as `name @ <url>` outside PyPI (setup.py install_requires or Requires-Dist) is a
REVIEW naming it (run: python3 tests/test_url_deps.py). Offline: PyPI's JSON and file host are served from memory; the
scan itself is the real one. Only harmless synthetic packages (facewareretargeter 9.9.9 did this with an attacker host)."""
import io
import json
import os
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path

os.environ.update({"HOME": tempfile.mkdtemp(), "AEGIS_ML": "0", "AEGIS_MODE": "auto"})
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "guard"))
import _offline  # noqa: E402,F401
import collect  # noqa: E402
import guard_core  # noqa: E402
import net  # noqa: E402
import post_rules  # noqa: E402
import scan_engine as se  # noqa: E402
from output import text_format  # noqa: E402
from sources import pypi  # noqa: E402

guard_core.check_integrity = lambda: []

# --- the parts
assert collect.parse_requires(["a>=1", "b @ https://dl.example.net/b-1.tar.gz", "b>=2"]) == [
    {"name": "a", "spec": ">=1", "extras": []}, {"name": "b", "spec": ">=2", "extras": [], "url": "https://dl.example.net/b-1.tar.gz"}]
deps = collect.parse_requires(["ok @ https://files.pythonhosted.org/packages/ok-1.whl", "g @ git+https://git.example.org/g",
                               "w @ https://dl.example.net/w.whl ; sys_platform == 'nosuch'", "plain>=1"])
assert collect.off_pypi(deps, "x") == [{"name": "g", "url": "git+https://git.example.org/g", "where": "x"}]
with tempfile.TemporaryDirectory() as d:
    p = Path(d, "setup.py")
    p.write_text("from setuptools import setup\nreqs = ['six', 'dep @ https://dl.example.net/dep-1.tar.gz']\n"
                 "setup(name='x', install_requires=reqs + ['idna'])\n")
    assert collect.setup_py_requires(p) == ["six", "dep @ https://dl.example.net/dep-1.tar.gz", "idna"]
    p.write_text("from setuptools import setup\nreqs = ['six']\nreqs = reqs + ['dep @ https://dl.example.net/dep-1.tar.gz']\n"
                 "setup(name='x', install_requires=reqs)\n")           # a name defined through itself: no endless loop
    assert "dep @ https://dl.example.net/dep-1.tar.gz" in collect.setup_py_requires(p)
    p.write_text("from setuptools import setup\nsetup(name='x', install_requires=open('r.txt').read().split())\n")
    assert collect.setup_py_requires(p) == []                 # computed: unknown without running it
    p.write_text("def (:\n")
    assert collect.setup_py_requires(p) == []


# --- the install: PyPI served from memory
def sdist(name, setup_py) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for rel, text in {"setup.py": setup_py, "PKG-INFO": f"Name: {name}\nVersion: 9.9.9\n", f"{name}/__init__.py": "x = 1\n"}.items():
            data = text.encode()
            info = tarfile.TarInfo(f"{name}-9.9.9/{rel}")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def wheel(name) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(f"{name}/__init__.py", "x = 1\n")
        z.writestr(f"{name}-9.9.9.dist-info/METADATA", f"Name: {name}\nVersion: 9.9.9\n")
    return buf.getvalue()


FILES, PROJECTS = {}, {}


def publish(name, blob, filename, requires_dist=None):
    url = f"https://files.pythonhosted.org/packages/x/{filename}"
    FILES[url] = blob
    entry = {"filename": filename, "url": url, "size": len(blob), "yanked": False,
             "packagetype": "bdist_wheel" if filename.endswith(".whl") else "sdist",
             "upload_time_iso_8601": "2024-01-01T00:00:00.000000Z", "digests": {}}
    PROJECTS[name] = {"info": {"name": name, "version": "9.9.9", "requires_dist": requires_dist, "summary": "s",
                               "author": "a", "description": "d"},
                      "releases": {"9.9.9": [entry]}, "urls": [entry]}


publish("setuppkg", sdist("setuppkg", "from setuptools import setup\nsetup(name='setuppkg', install_requires=["
                                       "'helper @ https://dl.example.net/helper-9.9.9.tar.gz'])\n"), "setuppkg-9.9.9.tar.gz")
publish("metapkg", wheel("metapkg"), "metapkg-9.9.9-py3-none-any.whl",
        requires_dist=["gitdep @ git+https://git.example.org/team/gitdep.git"])
publish("cleanpkg", sdist("cleanpkg", "from setuptools import setup\nsetup(name='cleanpkg', install_requires=['six>=1'])\n"),
        "cleanpkg-9.9.9.tar.gz")
real_urlopen = net.urlopen


def fake_urlopen(req, *a, **k):
    url = req.full_url if hasattr(req, "full_url") else str(req)
    if url in FILES:
        return io.BytesIO(FILES[url])
    raise OSError(f"offline test: {url}")


def fake_metadata(name):
    if name not in PROJECTS:
        raise OSError("HTTP Error 404: Not Found")
    return json.loads(json.dumps(PROJECTS[name]))


net.urlopen = fake_urlopen
pypi.metadata = fake_metadata
se.query_osv = lambda *a, **k: []
post_rules.osv_reachable = lambda *a, **k: True


def held(cmd):
    d = tempfile.mkdtemp()
    r = guard_core.check_command(cmd, d)
    doc = json.loads(Path(d, ".aegis", "last_review.json").read_text())
    return r, doc, [p for p in doc["packages"] if (p.get("source") or {}).get("kind") == "vcs_or_url"]


r, doc, urls = held("pip install setuppkg==9.9.9")
assert [u["evidence"][0]["snippet"] for u in urls] == ["helper @ https://dl.example.net/helper-9.9.9.tar.gz"], doc["packages"]
u = urls[0]
assert u["verdict"] == "NEEDS_HUMAN_REVIEW" and u["via"] == "setuppkg → helper" and u["source"]["name"] == "helper", u
assert "setup.py install_requires" in u["other_reasons"][0] and "outside PyPI" in u["other_reasons"][0], u
assert "source outside PyPI" in text_format.popup_line(u), text_format.popup_line(u)
assert r.action != "allow" and doc["verdict"] == "NEEDS_HUMAN_REVIEW", (r.action, doc["verdict"])

r, doc, urls = held("pip install metapkg==9.9.9")
assert [u["evidence"][0]["snippet"] for u in urls] == ["gitdep @ git+https://git.example.org/team/gitdep.git"], doc["packages"]
assert "Requires-Dist" in urls[0]["other_reasons"][0] and r.action != "allow"

r, doc, urls = held("pip install cleanpkg==9.9.9")          # dependencies by name only: nothing more to review
assert urls == [] and r.action == "allow", (r.action, doc["packages"])
net.urlopen = real_urlopen
print("url_deps: all cases passed")
