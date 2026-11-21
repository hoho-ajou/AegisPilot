#!/usr/bin/env python3
"""
AegisPilot - PostToolUse hook on Edit|MultiEdit|Write for Claude Code: a dependency file was written (requirements*.txt,
pyproject.toml, package.json, ...), so the checks its install will need start now, in the background (prescan.py).
Returns at once and never answers anything: the install command is still checked by the PreToolUse hook as always.
"""
import os
import sys

# the guard folder after the standard library, before site-packages (as in the PreToolUse hooks)
_GUARD = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:] = [p for p in sys.path if os.path.abspath(p or os.curdir) not in (_GUARD, os.path.join(_GUARD, "hooks"))]
sys.path.insert(next((i for i, p in enumerate(sys.path) if p.endswith(("site-packages", "dist-packages"))), len(sys.path)), _GUARD)


def main() -> None:
    import json
    import subprocess
    try:
        event = json.loads(sys.stdin.read())
        from adapters import claude_code as agent
        got = agent.file_write(event, with_text=False)
        if not got:
            return
        file_path, _, project_dir = got
        import prescan
        if not project_dir or prescan.command_for(file_path) is None or not prescan.enabled():
            return
        kw = {"start_new_session": True} if os.name == "posix" else {}
        if os.name == "posix":
            kw["preexec_fn"] = lambda: os.nice(10)          # behind the agent's own work
        subprocess.Popen([sys.executable, "-I", os.path.join(_GUARD, "guard_cli.py"), "prescan", "--project",
                          str(project_dir), str(file_path)], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, cwd=str(project_dir), close_fds=True, **kw)
    except Exception:
        pass                                                # a prescan that does not start changes nothing


if __name__ == "__main__":
    main()
    sys.exit(0)
