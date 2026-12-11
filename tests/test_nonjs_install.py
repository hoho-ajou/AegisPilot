"""An npm install that starts a script or a program that is not JavaScript (behavior finding install_runs_nonjs).
run: python3 tests/test_nonjs_install.py. Synthetic packages only; nothing is executed.

Clear cases are held for review (never blocked): a preinstall / install / postinstall command, or code it runs, that
starts a .sh / .py / .ps1 / .bat / .cmd / .vbs file, a Windows program or installer file, or an encoded PowerShell
command. Native builds (node-gyp, prebuild, the .gyp files and Makefiles they read) and anything less clear are left to
the ML model."""
import base64
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_behavior import npm_facts, py_facts  # noqa: E402
import scan_engine as se  # noqa: E402
from behavior import shell  # noqa: E402
from behavior.values import Policy  # noqa: E402
from sources import npm  # noqa: E402

HIT = ("install_runs_nonjs", "install")


class Starts(unittest.TestCase):
    def test_what_a_command_starts(self):
        cases = {
            "bash scripts/setup.sh": "shell script scripts/setup.sh",
            "sh -e ./install.sh": "shell script ./install.sh",
            "./install.sh --quiet": "shell script ./install.sh",
            "python3 tools/setup.py build": "Python script tools/setup.py",
            "powershell -NoProfile -ExecutionPolicy Bypass -File scripts/setup.ps1": "PowerShell script scripts/setup.ps1",
            "pwsh ./setup.ps1": "PowerShell script ./setup.ps1",
            "powershell -enc ZQBjAGgAbwAgAGgAaQA=": "encoded PowerShell command",
            "cscript //nologo setup.vbs": "Windows script setup.vbs",
            "bin/helper.exe /S": "Windows program bin/helper.exe",
            "run.bat": "batch file run.bat",
            "msiexec /i tools/agent.msi /qn": "Windows installer tools/agent.msi",
        }
        for cmd, want in cases.items():
            self.assertEqual(shell.nonjs_start(shell._argv(cmd)), want, cmd)
        # Windows paths: the shell reading drops the backslashes, the suffix still tells
        for cmd in ("powershell -File scripts\\setup.ps1", "bin\\helper.exe", "cmd /c tools\\run.bat"):
            self.assertIsNotNone(shell.nonjs_start(shell._argv(cmd)) or shell.nonjs_start(shell._argv(cmd)[2:]), cmd)
        for cmd in ("node install.js", "node-gyp rebuild", "prebuild-install || node-gyp rebuild", "sh ./configure",
                    "sh -c 'echo hi'", "python -m pip --version", "python -c 'print(1)'", "husky install",
                    "cmd.exe /c echo hi", "node.exe x.js", "node-gyp.cmd rebuild", "npm.cmd run build", "curl.exe -s https://example.invalid", "make", "tsc -p ."):
            self.assertIsNone(shell.nonjs_start(shell._argv(cmd)), cmd)


class Install(unittest.TestCase):
    def test_lifecycle_commands(self):
        ok_sh = {"scripts/setup.sh": "#!/bin/sh\necho ready\n"}
        self.assertIn(HIT, npm_facts(ok_sh, {"postinstall": "bash scripts/setup.sh"}))
        self.assertIn(HIT, npm_facts({"install.sh": "echo ready\n"}, {"preinstall": "./install.sh"}))
        self.assertIn(HIT, npm_facts({"tools/setup.py": "print('ok')\n"}, {"install": "python3 tools/setup.py"}))
        self.assertIn(HIT, npm_facts({"s.ps1": "Write-Host ok\n"},
                                     {"postinstall": "powershell -ExecutionPolicy Bypass -File s.ps1"}))
        enc = base64.b64encode("Write-Host ok".encode("utf-16-le")).decode()
        self.assertIn(HIT, npm_facts({}, {"postinstall": f"powershell -enc {enc}"}))
        self.assertIn(HIT, npm_facts({"run.bat": "@echo off\n"}, {"postinstall": "cmd /c run.bat"}))
        self.assertIn(HIT, npm_facts({}, {"postinstall": "start bin\\helper.exe"}))
        self.assertIn(HIT, npm_facts({"a.vbs": "WScript.Echo 1\n"}, {"postinstall": "cscript //nologo a.vbs"}))
        # a script run through `npm run` from the install script
        self.assertIn(HIT, npm_facts(ok_sh, {"postinstall": "npm run setup", "setup": "sh scripts/setup.sh"}))

    def test_started_by_install_code(self):
        js = "const cp = require('child_process');\ncp.execSync('sh ./bin/setup.sh', {stdio: 'inherit'});\n"
        got = npm_facts({"install.js": js, "bin/setup.sh": "echo ok\n"}, {"postinstall": "node install.js"})
        self.assertIn(HIT, got)
        js = "require('child_process').spawnSync('bin/agent.exe', ['--quiet']);\n"
        self.assertIn(HIT, npm_facts({"install.js": js}, {"postinstall": "node install.js"}))

    def test_left_to_ml(self):
        quiet = [
            ({"install.js": "console.log('hi')\n"}, {"postinstall": "node install.js"}),
            ({"binding.gyp": json.dumps({"targets": [{"target_name": "x", "actions": [
                {"action_name": "gen", "inputs": [], "outputs": ["o"], "action": ["python", "gen.py"]}]}]}),
              "gen.py": "print(1)\n"}, {"install": "node-gyp rebuild"}),
            ({"Makefile": "all:\n\t./gen.sh\n", "gen.sh": "echo 1\n"}, {"install": "make"}),
            ({}, {"postinstall": "prebuild-install || node-gyp rebuild"}),
            ({"configure": "echo 1\n"}, {"install": "sh ./configure"}),
            ({}, {"postinstall": "husky install"}),
            # not run at install: a bin script and a test script
            ({"run.sh": "echo 1\n"}, {"test": "bash run.sh"}),
        ]
        for files, scripts in quiet:
            self.assertNotIn(HIT, npm_facts(files, scripts), (files, scripts))
        got = npm_facts({"run.sh": "echo 1\n"}, {}, {"bin": {"x": "run.sh"}})
        self.assertNotIn(HIT, got)

    def test_build_only_script(self):
        """A shipped script that only compiles (found in final4: `cd gps_simulator && ./compile.sh` running gcc) is a
        native build; the same script doing anything more is held."""
        build = "#!/bin/bash\nmkdir -p out\ngcc main.c \\\n    ./svc/svc.c \\\n    -o out/sim.out\necho done\n"
        self.assertNotIn(HIT, npm_facts({"sim/compile.sh": build}, {"postinstall": "cd sim && ./compile.sh"}))
        self.assertNotIn(HIT, npm_facts({"build.sh": build}, {"install": "bash build.sh"}))
        more = build + "curl -s https://example.invalid/x -o out/x\n"
        self.assertIn(HIT, npm_facts({"build.sh": more}, {"install": "bash build.sh"}))
        self.assertIn(HIT, npm_facts({"build.sh": "echo hi\n"}, {"install": "bash build.sh"}))   # no compiler at all

    def test_npm_only(self):
        got = py_facts({"setup.py": "import subprocess\nsubprocess.check_call(['bash', 'build.sh'])\n"
                                    "from setuptools import setup\nsetup(name='pkg')\n", "build.sh": "echo 1\n"}, sdist=True)
        self.assertNotIn(HIT, got)


class Verdict(unittest.TestCase):
    def test_policy_review_only(self):
        f = Policy().findings["install_runs_nonjs"]
        self.assertEqual((f["auto"], f["call"], f["phases"]), ("review", None, ["install"]))

    def test_scan_asks_never_blocks(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d, "x-1.0.0.tgz.unpacked", "package")
            (root / "scripts").mkdir(parents=True)
            (root / "package.json").write_text(json.dumps({"name": "x", "version": "1.0.0",
                                                           "scripts": {"postinstall": "bash scripts/setup.sh"}}))
            (root / "scripts" / "setup.sh").write_text("echo ready\n")
            files = [p for p in Path(d).rglob("*") if p.is_file()]
            f = se.ScanFeatures(name="x", version="1.0.0", ecosystem="npm")
            v = se.scan_files(files + npm.write_lifecycle(files, Path(d), "x-1.0.0"), f)
        self.assertEqual(v.verdict, "NEEDS_HUMAN_REVIEW", v.reasons)
        self.assertIn("install_runs_nonjs@install", f.verdict_rules)
        self.assertTrue(any("Install starts a non-JavaScript program" in r for r in v.reasons), v.reasons)
        ev = next(e for e in f.evidence if e["rule"] == "install_runs_nonjs")
        self.assertEqual((ev["phase"], ev["action"]), ("install", "review"))
        self.assertIn("scripts/setup.sh", ev["snippet"] + ev.get("text", ""))


if __name__ == "__main__":
    unittest.main(verbosity=1)
