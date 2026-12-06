"""System install (guard/system_install.py, guard_cli.py system-install; 2026-10-23), into a temporary root (--root):
files, permissions, compiled cache, Claude Code managed-settings drop-in, refusals. run: python3 tests/test_system_install.py"""
import json
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
# where Claude Code reads managed settings (system_install.CLAUDE_MANAGED), below --root
MANAGED = Path("Library/Application Support/ClaudeCode") if sys.platform == "darwin" else Path("etc/claude-code")

with tempfile.TemporaryDirectory() as t:
    t = Path(t)
    dist = t / "dist"
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "build_dist.py"), "test", "--out", str(dist), "--skip-tests"],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    cli = lambda *a: subprocess.run([sys.executable, "-I", str(dist / "guard_cli.py"), *a], capture_output=True, text=True)  # noqa: E731

    if os.geteuid() != 0:                                        # a plain user is told to use sudo
        p = cli("system-install")
        assert p.returncode == 2 and "sudo" in p.stdout, p.stdout
    p = cli("system-install", "--dry-run", "--managed-hooks-only")
    assert p.returncode == 0 and '"allowManagedHooksOnly": true' in p.stdout and "/opt/aegis-pilot/hooks/pretooluse_check.py" in p.stdout

    root = t / "root"
    p = cli("system-install", "--root", str(root))
    assert p.returncode == 0, p.stdout + p.stderr
    inst = root / "opt" / "aegis-pilot"
    assert (inst / "guard_core.py").is_file() and (inst / "RELEASE_MANIFEST.json").is_file()
    assert any(inst.joinpath("__pycache__").glob("guard_core.*.pyc"))                      # compiled at install time
    assert stat.S_IMODE((inst / "guard_core.py").stat().st_mode) == 0o644 and stat.S_IMODE(inst.stat().st_mode) == 0o755
    dropin = json.loads((root / MANAGED / "managed-settings.d" / "aegis-pilot.json").read_text())
    cmds = [h["command"] for g in dropin["hooks"]["PreToolUse"] for h in g["hooks"]]
    assert cmds == ["python3 -I /opt/aegis-pilot/hooks/pretooluse_check.py",
                    "python3 -I /opt/aegis-pilot/hooks/pretooluse_editwrite_check.py"], cmds
    assert "allowManagedHooksOnly" not in dropin                                            # opt-in only
    assert json.loads((root / "etc" / "aegis" / "config.json").read_text()) == {"env": {}}
    p = subprocess.run([sys.executable, "-I", str(inst / "guard_cli.py"), "verify"], capture_output=True, text=True)
    assert p.returncode == 0, p.stdout                                                       # the installed copy checks clean
    # the administrator's switches survive a reinstall
    (root / "etc" / "aegis" / "config.json").write_text('{"env": {"AEGIS_CACHE": "1"}}')
    assert cli("system-install", "--root", str(root)).returncode == 0
    assert "AEGIS_CACHE" in (root / "etc" / "aegis" / "config.json").read_text()
    # a link in the build (to a file only root may read) is not installed; a compileall.py in the current folder never runs
    secret = t / "secret"; secret.write_text("root only\n")
    (dist / "notes.txt").symlink_to(secret)
    p = cli("system-install", "--root", str(t / "root3"))
    assert p.returncode == 1 and "link" in p.stdout and not (t / "root3" / "opt" / "aegis-pilot").exists(), p.stdout
    (dist / "notes.txt").unlink()
    planted = t / "cwd"; planted.mkdir()
    (planted / "compileall.py").write_text(f"open({str(t / 'ran')!r}, 'w').write('x')\n")
    p = subprocess.run([sys.executable, "-I", str(dist / "guard_cli.py"), "system-install", "--root", str(t / "root4")],
                       capture_output=True, text=True, cwd=planted)
    assert p.returncode == 0 and not (t / "ran").exists(), p.stdout + p.stderr
    # a changed build is not installed
    (dist / "mode.py").write_text((dist / "mode.py").read_text() + "# changed\n")
    p = cli("system-install", "--root", str(t / "root2"))
    assert p.returncode == 1 and "Not installed" in p.stdout and not (t / "root2" / "opt").exists(), p.stdout
    # uninstall removes the guard and the drop-in, not the administrator's config
    p = cli("system-uninstall", "--root", str(root))
    assert p.returncode == 0 and not inst.exists() and not (root / MANAGED / "managed-settings.d" / "aegis-pilot.json").exists()
    assert (root / "etc" / "aegis" / "config.json").exists()

# a real install runs only from a copy only root can change: a user-owned build is refused (dry-run says so, with the
# fresh-download command), and the rule itself on fake owners: root-owned tree, a sticky world-writable /tmp above
sys.path.insert(0, str(ROOT / "guard"))
import system_install as si  # noqa: E402
with tempfile.TemporaryDirectory() as t:
    dist = Path(t) / "dist"
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "build_dist.py"), "test", "--out", str(dist), "--skip-tests"],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    p = subprocess.run([sys.executable, "-I", str(dist / "guard_cli.py"), "system-install", "--dry-run"], capture_output=True, text=True)
    assert p.returncode == 0 and "is refused" in p.stdout and "clone -q --depth 1" in p.stdout and "--branch v" in p.stdout, p.stdout
    assert "not owned by root" in si.user_writable(dist)
    import stat as st_
    from unittest import mock

    class S:
        def __init__(self, uid, mode):
            self.st_uid, self.st_mode = uid, mode
    def fake(owner_of):
        def stat_(self, *a, **k):
            return owner_of(str(self))
        return stat_
    root_tree = lambda p: S(0, st_.S_IFDIR | (0o1777 if p == str(Path(t)) or p == "/tmp" else 0o755))  # noqa: E731
    with mock.patch.object(Path, "stat", fake(root_tree)), mock.patch.object(si.os, "lstat", lambda p: S(0, 0o644)):
        assert si.user_writable(dist) is None
    with mock.patch.object(Path, "stat", fake(lambda p: S(0, st_.S_IFDIR | (0o775 if p == str(dist) else 0o755)))), \
            mock.patch.object(si.os, "lstat", lambda p: S(0, 0o644)):
        assert "written by other users" in si.user_writable(dist)
    with mock.patch.object(Path, "stat", fake(root_tree)), mock.patch.object(si.os, "lstat", lambda p: S(1000, 0o644)):
        assert "not root-owned" in si.user_writable(dist)
print("system_install: all cases passed")
