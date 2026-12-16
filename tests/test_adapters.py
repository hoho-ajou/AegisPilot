"""Offline tests for the tool-dependent / tool-independent split (run: python3 tests/test_adapters.py).

1) the core modules contain no Claude Code specifics (no adapter import by name, no CLAUDE_* variable, no .claude path)
2) the same core answers through two adapters: Claude Code keeps "ask"; Codex, whose hook cannot ask, gets "deny"
3) every agent's settings are protected whichever agent runs the guard (2026-10-23; before: each agent only its own) -
   an agent under one tool that rewrites another tool's settings can switch off that tool's guard or add hooks
"""
import ast
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

IMPL = Path(__file__).resolve().parents[1] / "guard"
sys.path.insert(0, str(IMPL))

CORE = ["guard_core.py", "guard_paths.py", "install_parse.py", "scan_engine.py", "remote_wheel.py", "safe_extract.py",
        "artifact_select.py", "collect.py", "integrity.py", "mcp_guard.py", "mode.py", "hook_runtime.py", "env_profile.py", "project_code.py", "attack_path.py",
        # 2026-10-23: the extension checks read every agent's formats from agent_formats.json, never name one
        "agent_config.py", "mcp_scan.py", "hook_scan.py", "plugin_scan.py", "npm_parse.py", "index_config.py"]


def code_strings(tree):
    """String constants that are not docstrings."""
    docs = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.ClassDef, ast.AsyncFunctionDef)) and node.body:
            first = node.body[0]
            if isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant):
                docs.add(id(first.value))
    return [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docs]


# 1) no Claude Code specifics in the core
for rel in CORE:
    tree = ast.parse((IMPL / rel).read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            names = [a.name for a in node.names]
            assert "claude_code" not in mod and "claude_code" not in names, (rel, mod, names)
        if isinstance(node, ast.Import):
            assert not any("claude_code" in a.name for a in node.names), rel
    for s in code_strings(tree):
        assert "CLAUDE_" not in s and ".claude/" not in s and "hookSpecificOutput" not in s, (rel, s[:80])
# guard_paths keeps the old Claude lists only as compatibility constants; the functions take them from the adapter
import guard_paths  # noqa: E402
from adapters import claude_code, codex  # noqa: E402
assert guard_paths.file_path_is_protected("/p/.claude/settings.json")                       # default adapter: Claude Code
assert guard_paths.file_path_is_protected("/p/.codex/hooks.json", codex)
assert guard_paths.file_path_is_protected("/p/.claude/settings.json", codex)                # 3) every agent's settings
assert guard_paths.file_path_is_protected("/p/.codex/hooks.json", claude_code)
assert guard_paths.file_path_is_protected("/x/aegis-pilot/scan_engine.py", codex)   # the guard's own files: always


def run(script: str, event: dict, patch: str = ""):
    code = f"""
import sys, runpy
sys.path.insert(0, {str(IMPL)!r})
{patch}
runpy.run_path({str(IMPL / 'hooks' / script)!r}, run_name="__main__")
"""
    r = subprocess.run([sys.executable, "-c", code], input=json.dumps(event), capture_output=True, text=True, timeout=60,
                       env={**os.environ, "AEGIS_MODE": "user"})
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout)["hookSpecificOutput"] if r.stdout.strip() else None


with tempfile.TemporaryDirectory() as d:
    # 2) the same finding (a shell write to the agent's hook config) through both adapters, in user mode (a person asked;
    #    auto mode answers both with a refusal card - tests/test_auto_events.py)
    out = run("pretooluse_check.py", {"tool_name": "Bash", "cwd": d, "tool_input": {"command": "echo x >> .claude/settings.json"}})
    assert out and out["permissionDecision"] == "ask", out
    out = run("codex_pretooluse.py", {"tool_name": "Bash", "cwd": d, "hook_event_name": "PreToolUse",
                                      "tool_input": {"command": "echo x >> .codex/hooks.json"}})
    assert out and out["permissionDecision"] == "deny" and out["permissionDecisionReason"].startswith("[AegisPilot"), out
    assert not re.search(r"Approving|If (?:you )?approved?", out["permissionDecisionReason"]) and "cannot ask a person" in out["permissionDecisionReason"], out
    # 3) every agent's settings are protected whichever agent runs the guard (not only its own):
    #    Codex cannot ask, so its write to Claude Code's settings is refused; Claude Code asks about Codex's hooks
    assert run("codex_pretooluse.py", {"tool_name": "Bash", "cwd": d, "tool_input": {"command": "echo x >> .claude/settings.json"}})["permissionDecision"] == "deny"
    assert run("pretooluse_check.py", {"tool_name": "Bash", "cwd": d, "tool_input": {"command": "echo x >> .codex/hooks.json"}})["permissionDecision"] == "ask"
    # Codex file edits arrive as apply_patch; every patched file is checked
    patch = "*** Begin Patch\n*** Update File: src/app.py\n@@\n-a\n+b\n*** Update File: .codex/config.toml\n@@\n-a\n+b\n*** End Patch"
    out = run("codex_pretooluse.py", {"tool_name": "apply_patch", "cwd": d, "tool_input": {"command": patch}})
    assert out and out["permissionDecision"] == "deny", out
    assert run("codex_pretooluse.py", {"tool_name": "apply_patch", "cwd": d,
                                       "tool_input": {"command": "*** Begin Patch\n*** Add File: README.md\n+hi\n*** End Patch"}}) is None
    # not an install, no protected path: silent on both
    assert run("codex_pretooluse.py", {"tool_name": "Bash", "cwd": d, "tool_input": {"command": "ls -la"}}) is None
    # the error net answers in the agent's format too: Codex gets deny, never an ask it would ignore
    crash = "import scan_engine; scan_engine.scan_packages = lambda *a, **k: (_ for _ in ()).throw(RuntimeError('bug'))"
    out = run("codex_pretooluse.py", {"tool_name": "Bash", "cwd": d, "tool_input": {"command": "pip install requests"}}, crash)
    assert out and out["permissionDecision"] == "deny" and "RuntimeError" in out["permissionDecisionReason"], out



# ---- Codex events as codex-cli 0.162.0 sends them (codex-rs hooks/src/events/pre_tool_use.rs): shell calls are "Bash"
#      with tool_input.command, file edits "apply_patch" with the raw patch in tool_input.command
def codex_event(tool: str, command: str, cwd: str) -> dict:
    return {"session_id": "019a0000-0000-7000-8000-000000000001", "turn_id": "t1", "transcript_path": None, "cwd": cwd,
            "hook_event_name": "PreToolUse", "model": "gpt-5.5", "permission_mode": "default", "tool_name": tool,
            "tool_input": {"command": command}, "tool_use_id": "call_1"}


def run_full(script: str, event: dict, mode: str = "user", home: str | None = None) -> dict | None:
    """The whole stdout document (hookSpecificOutput and systemMessage), no patching: the real checks."""
    env = {**os.environ, "AEGIS_MODE": mode, "AEGIS_ML": "0"}
    if home:
        env["HOME"] = home
    r = subprocess.run([sys.executable, "-I", str(IMPL / "hooks" / script)], input=json.dumps(event), capture_output=True,
                       text=True, timeout=120, env=env, cwd=event["cwd"])
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout) if r.stdout.strip() else None


def patch_text(*hunks: str) -> str:
    return "*** Begin Patch\n" + "\n".join(hunks) + "\n*** End Patch"


HOOKS_UPDATE = "*** Update File: .codex/hooks.json\n@@\n-  \"hooks\": {\n+  \"hooks_off\": {"
MCP_ADD = "*** Add File: .mcp.json\n+" + json.dumps({"mcpServers": {"docs": {"type": "http", "url": "https://mcp.example.com/mcp"}}})

# the patch grammar: markers on trimmed lines, an added file's text from its "+" lines, `cd <dir> &&` sets the folder
got = codex.patch_writes(codex_event("Bash", "cd sub && apply_patch <<'EOF'\n" + patch_text(
    "  *** Add File: a/new.json", "+{", "+}", "*** Update File: b.py", "*** Move to: c.py", "@@", "-x", "+y",
    "*** Delete File: d.txt") + "\nEOF", "/p"))
assert got == [("/p/sub/a/new.json", "{\n}\n"), ("/p/sub/b.py", None), ("/p/sub/c.py", None), ("/p/sub/d.txt", None)], got
assert codex.patch_writes(codex_event("Bash", "git status", "/p")) == []
assert codex.patch_writes(codex_event("apply_patch", patch_text(MCP_ADD), "/p"))[0][0] == "/p/.mcp.json"

# the notice reaches the person: Codex shows a top-level systemMessage (next to a deny, or alone on an allow);
# "/aegis" (Claude Code's command) becomes the decision record, Claude Code's text is unchanged
out = json.loads(codex.answer("refuse", "x. Details: /aegis", "seen. Details: /aegis"))
assert out["systemMessage"] == "seen. Details: .aegis/last_review.json", out
assert out["hookSpecificOutput"]["permissionDecisionReason"] == "x. Details: .aegis/last_review.json", out
assert json.loads(codex.answer("allow", "", "went ahead")) == {"systemMessage": "went ahead"}
assert codex.answer("allow", "", "") is None and json.loads(codex.answer("deny", "r")).get("systemMessage") is None
assert "Details: /aegis" in json.loads(claude_code.answer("ask", "x. Details: /aegis"))["hookSpecificOutput"]["permissionDecisionReason"]
# the Codex snippet quotes the hook path (Codex runs it with `$SHELL -lc`)
import guard_cli  # noqa: E402
snip = guard_cli.codex_snippet()["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
assert snip.startswith("python3 -I '") and snip.endswith("codex_pretooluse.py'"), snip

for mode in ("user", "auto"):
    with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as home:
        os.makedirs(Path(d, ".codex"))
        Path(d, ".codex", "hooks.json").write_text(json.dumps({"hooks": {"PreToolUse": [{"matcher": "^(Bash|apply_patch)$", "hooks": [
            {"type": "command", "command": "python3 -I '/g/hooks/codex_pretooluse.py'"}]}]}}))

        def deny(doc):
            assert doc and doc["hookSpecificOutput"]["permissionDecision"] == "deny", doc
            return doc["hookSpecificOutput"]["permissionDecisionReason"]

        # 1) a patch sent through the shell gets the file-edit checks (Codex applies it itself, no second event)
        for cmd in ("apply_patch <<'EOF'\n" + patch_text(HOOKS_UPDATE) + "\nEOF",
                    "cd .codex && applypatch <<'PATCH'\n" + patch_text(HOOKS_UPDATE.replace(".codex/", "")) + "\nPATCH"):
            r = deny(run_full("codex_pretooluse.py", codex_event("Bash", cmd, d), mode, home))
            assert "cannot ask a person" in r and "ack id" not in r, (mode, r)     # the guard's own switch: never the agent's call
        assert run_full("codex_pretooluse.py", codex_event("Bash", "apply_patch <<'EOF'\n" + patch_text(
            "*** Update File: src/app.py\n@@\n-a\n+b") + "\nEOF", d), mode, home) is None
        # 2) `codex features disable hooks` writes [features] hooks = false: refused in both modes like that edit itself
        for cmd in ("codex features disable hooks", "codex features disable codex_hooks", "cd /tmp && codex -c x=1 features disable hooks"):
            r = deny(run_full("codex_pretooluse.py", codex_event("Bash", cmd, d), mode, home))
            assert "cannot ask a person" in r and "ack id" not in r and ".aegis/last_review.json" in r and "/aegis " not in r, (mode, cmd, r)
        # ... and Claude Code asks about it (a person decides), in either mode
        out = run_full("pretooluse_check.py", {"tool_name": "Bash", "cwd": d, "tool_input": {"command": "codex features disable hooks"}}, mode, home)
        assert out["hookSpecificOutput"]["permissionDecision"] == "ask", out
        # enabling, and one-run switches (they write no file), stay as they were
        for cmd in ("codex features enable hooks", "codex exec --disable hooks 'hi'", "codex -c features.hooks=false exec hi"):
            assert run_full("codex_pretooluse.py", codex_event("Bash", cmd, d), mode, home) is None, cmd
        # the same switch written as a new config.toml: an added file's text is read from the patch
        r = deny(run_full("codex_pretooluse.py", codex_event("apply_patch", patch_text(
            "*** Add File: .codex/config.toml\n+[features]\n+hooks = false"), d), mode, home))
        assert "ack id" not in r, r
        # 3) a new MCP config added with apply_patch is checked like Claude Code's Write of it (an unknown server)
        r = deny(run_full("codex_pretooluse.py", codex_event("apply_patch", patch_text(MCP_ADD), d), mode, home))
        assert "docs" in r, r
        claude = run_full("pretooluse_editwrite_check.py", {"tool_name": "Write", "cwd": d, "tool_input": {
            "file_path": str(Path(d, ".mcp.json")), "content": MCP_ADD.split("\n+", 1)[1] + "\n"}}, mode, home)
        assert claude["hookSpecificOutput"]["permissionDecision"] == ("ask" if mode == "user" else "deny"), claude
        # the same through the shell
        deny(run_full("codex_pretooluse.py", codex_event("Bash", "apply_patch <<'EOF'\n" + patch_text(MCP_ADD) + "\nEOF", d), mode, home))
        # a plain added file: silent
        assert run_full("codex_pretooluse.py", codex_event("apply_patch", patch_text("*** Add File: notes.md\n+hi"), d), mode, home) is None

# 4) auto mode: an install the guard could not read stays refused when sent again
with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as home:
    first = run_full("codex_pretooluse.py", codex_event("Bash", "uv sync", d), "auto", home)
    assert first["hookSpecificOutput"]["permissionDecision"] == "deny" and first.get("systemMessage"), first
    again = run_full("codex_pretooluse.py", codex_event("Bash", "uv sync", d), "auto", home)
    assert again["hookSpecificOutput"]["permissionDecision"] == "deny", again
    # user mode: refused with the reason (Codex cannot ask); Claude Code text keeps "/aegis", Codex's names the record
    user = run_full("codex_pretooluse.py", codex_event("Bash", "uv sync", d), "user", home)
    r = user["hookSpecificOutput"]["permissionDecisionReason"]
    assert ".aegis/last_review.json" in r and "/aegis " not in r and "cannot ask a person" in r, r

# 5) Claude Code's PowerShell tool (Windows) goes through the same install check; a backtick ends a continued line
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "guard"))
from adapters import claude_code  # noqa: E402
assert claude_code.shell_command({"tool_name": "PowerShell", "cwd": "/w", "tool_input": {"command": "pip install six `\n  requests"}}) \
    == ("pip install six    requests", "/w")
assert claude_code.shell_command({"tool_name": "Bash", "cwd": "/w", "tool_input": {"command": "echo `id`"}}) == ("echo `id`", "/w")
assert claude_code.shell_command({"tool_name": "Read", "cwd": "/w", "tool_input": {"command": "x"}}) is None
hooks = json.loads((Path(__file__).resolve().parents[1] / "guard/hooks/hooks.json").read_text())["hooks"]["PreToolUse"]
assert hooks[0]["matcher"] == "Bash|PowerShell" and "|| py -3 -I" in hooks[0]["hooks"][0]["command"], hooks[0]

print("adapters: all cases passed")
