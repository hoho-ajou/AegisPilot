#!/usr/bin/env python3
"""
AegisPilot - PreToolUse hook for Codex CLI (see adapters/codex.py).

One hook for both tools Codex routes through PreToolUse that matter here: "Bash" (install commands, shell writes to
protected paths, and patches sent through the shell) and "apply_patch" (file edits; every patched file is checked).
Same core as the Claude Code hooks (guard_core); only the event reading and the answer format differ, and Codex cannot
ask a person, so a CONFIRM is sent as a refusal with the reason.

~/.codex/hooks.json or <repo>/.codex/hooks.json, not both (matcher is a regex on tool_name; Codex runs the command
with `$SHELL -lc`, so the path is quoted - `guard_cli.py snippet codex` prints it):
  {"hooks": {"PreToolUse": [{"matcher": "^(Bash|apply_patch)$",
     "hooks": [{"type": "command", "command": "python3 -I '/ABS/PATH/guard/hooks/codex_pretooluse.py'", "timeout": 600}]}]}}
"""
import os
import sys

# The guard folder goes AFTER the standard library and before site-packages: first on the path, a file
# named like a standard module (json.py) planted next to the guard would be imported instead of it. Only sys and os
# (loaded by Python at start) are used before this line.
_GUARD = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:] = [p for p in sys.path if os.path.abspath(p or os.curdir) not in (_GUARD, os.path.join(_GUARD, "hooks"))]
sys.path.insert(next((i for i, p in enumerate(sys.path) if p.endswith(("site-packages", "dist-packages"))), len(sys.path)), _GUARD)

from pathlib import Path

import hook_runtime  # noqa: E402
from adapters import codex as agent  # noqa: E402


def relevant(event: dict) -> bool:
    from guard_core import command_is_relevant, file_is_relevant
    got = agent.shell_command(event)
    if got and command_is_relevant(got[0], agent):
        return True
    return any(file_is_relevant(f, agent) for f in agent.patched_files(event))


def main(event: dict) -> None:
    from guard_core import ALLOW, check_command, check_file_write
    notices = []

    def settle(decision) -> bool:
        """True once a decision was sent (a refusal ends the event); an allow's notice is kept for the end."""
        if decision.action == ALLOW:
            if decision.notice:
                notices.append(decision.notice)
            return False
        if decision.detail:
            print(decision.detail, file=sys.stderr)
        hook_runtime.emit(decision.action, decision.reason, decision.notice)
        return True

    got = agent.shell_command(event)
    if got and settle(check_command(got[0], got[1], agent,
                                    actor={k: event.get(k) for k in ("session_id", "agent_id") if event.get(k)})):
        return
    # apply_patch, or a patch sent through the shell (`apply_patch <<'EOF'`: Codex applies it itself, no second event):
    # every patched file gets the file-edit checks; an added file's text is known, so a new MCP / hook / plugin config
    # is scanned like a Claude Code Write
    project_dir = event.get("cwd") or "."
    for file_path, text in agent.patch_writes(event):
        if settle(check_file_write(file_path, text, project_dir, agent)):
            return
    if notices:                 # allowed, but the person is told (auto mode: the agent went ahead as is)
        hook_runtime.emit("allow", "", "\n".join(dict.fromkeys(notices)))


if __name__ == "__main__":
    hook_runtime.run(main, relevant, "Codex hook", agent)
