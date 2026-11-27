"""
AegisPilot - Codex CLI adapter (written from the official hook docs; run once per case with real
codex-cli 0.162.0 on 2026-10-13: install refused -> requirements fixed -> installed, .codex/hooks.json write refused).

Codex PreToolUse hook contract (https://learn.chatgpt.com/docs/hooks.md, read 2026-10-13):
  - stdin: {"cwd", "hook_event_name": "PreToolUse", "tool_name", "tool_input", "session_id", "model", ...}
           shell commands: tool_name "Bash", tool_input.command; file edits: tool_name "apply_patch", the patch text in
           tool_input.command ("*** Add File: <path>" / "*** Update File: <path>" / "*** Delete File: <path>")
  - stdout: {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "deny",
            "permissionDecisionReason": "..."}}; plain text on stdout is ignored
  - stdout may also carry a top-level "systemMessage" (alone, or next to a deny): Codex shows it to the person as a
    warning. The guard's notice goes there (codex-rs hooks/src/engine/output_parser.rs, rust-v0.162.0).
  - "ask" is "parsed but not supported yet": Codex marks the hook as failed and RUNS the tool call. So this adapter
    never answers "ask" - a CONFIRM becomes a refusal with the same reason (SUPPORTS_CONFIRM = False).
  - hooks live in ~/.codex/hooks.json, <repo>/.codex/hooks.json or [hooks] in config.toml; project hooks need the
    project trusted, and non-managed hooks must be reviewed (/hooks) before they run. Default timeout 600 s.
  - the docs: "Treat tool hooks as a useful guardrail, not a complete enforcement boundary."

Codex's extension formats (config.toml [mcp_servers] / [plugins], hooks.json, `codex mcp add`) are data in
agent_formats.json and read by agent_config.py, so they are checked whichever agent edits them. Codex's
own edits arrive as apply_patch: an added file ("*** Add File:") carries its whole text in its "+" lines, so a new MCP /
hook / plugin config gets the same scan as a Claude Code Write; an updated file has no reliable text after the patch,
so config.toml is then a protected path (refusal with the reason) and the scan does not run. A patch can also come
through the shell (`apply_patch <<'EOF'`, which Codex applies itself): its files get the same checks.
Surface: no documented environment marker was checked, so it reports "unknown" (default width).
"""
from __future__ import annotations

import json
import os
import re

NAME = "codex"
SUPPORTS_CONFIRM = False
CONFIG_FRAGMENTS = [".codex/config.toml", ".codex/hooks.json", ".codex/hooks/"]
MCP_CONFIG_NAMES: tuple[str, ...] = ()
CONFIG_ENV_VARS = ("CODEX_HOME",)                 # moves the config folder (hooks.json, config.toml)


# Codex's switch for every hook, the guard's included: `[features] hooks = false` in config.toml (`codex_hooks` is the
# older name of the same feature; both checked with codex-cli 0.162.0 `codex features list`). Key paths in the settings
# document; guard_paths.settings_change_disables_guard reads them from every adapter.
HOOKS_OFF_KEYS = (("features", "hooks"), ("features", "codex_hooks"))
_HOOK_FEATURES = {k[-1] for k in HOOKS_OFF_KEYS}
# options of `codex` and `codex features` that take a value (codex-cli 0.162.0 --help)
_VALUE_OPTS = {"-c", "--config", "--enable", "--disable", "-p", "--profile", "-m", "--model", "-C", "--cd",
               "-s", "--sandbox", "-a", "--ask-for-approval", "--local-provider", "-i", "--image", "--add-dir"}


def argv_disables_hooks(argv: list) -> bool:
    """`codex [options] features [options] disable hooks`: writes `[features] hooks = false` to config.toml, which turns
    every Codex hook off from the next tool call on (checked with codex-cli 0.162.0). `enable` turns hooks on and is not
    counted. A one-run switch (`codex exec --disable hooks`, `-c features.hooks=false`) writes nothing and is not
    counted either (docs/how-it-works.md, Limits)."""
    if not argv or os.path.basename(str(argv[0])).lower() != "codex":
        return False
    words, i = [], 1
    while i < len(argv):                      # the subcommand words, options and their values left out
        a = str(argv[i])
        if a in _VALUE_OPTS:
            i += 2
            continue
        if not a.startswith("-"):
            words.append(a)
        i += 1
    return words[:2] == ["features", "disable"] and any(w in _HOOK_FEATURES for w in words[2:])


def command_disables_hooks(command: str) -> bool:
    """argv_disables_hooks for each simple command of a shell command line (text only, nothing runs)."""
    import shlex
    if "codex" not in command or "features" not in command:
        return False
    for seg in re.split(r"&&|\|\||[;&|\n()`]", command):
        try:
            argv = shlex.split(seg)
        except ValueError:
            argv = seg.split()
        while argv and (re.fullmatch(r"\w+=.*", argv[0]) or argv[0] in ("sudo", "env", "exec", "command", "nohup")):
            argv = argv[1:]
        if argv_disables_hooks(argv):
            return True
    return False


def detect_surface(env=None) -> dict:
    env = os.environ if env is None else env
    try:
        cols = int(env.get("COLUMNS", ""))
    except (TypeError, ValueError):
        cols = None
    width = max(40, min(100, cols)) if cols else 60
    return {"surface": "unknown", "entrypoint": "codex", "attended": None, "columns": cols, "width": width}


def _command_text(tool_input) -> str:
    cmd = (tool_input or {}).get("command", "") if isinstance(tool_input, dict) else ""
    if isinstance(cmd, list):                      # defensive: an argv list instead of a string
        cmd = " ".join(str(c) for c in cmd)
    return cmd if isinstance(cmd, str) else ""


def shell_command(event: dict):
    if event.get("tool_name") != "Bash":
        return None
    return _command_text(event.get("tool_input")), event.get("cwd") or os.getcwd()


# The patch grammar of codex-rs/apply-patch (rust-v0.162.0, streaming_parser.rs): markers are matched on the trimmed
# line, an added file's text is its "+" lines (prefix dropped, each ended with a newline).
_BEGIN, _END = "*** Begin Patch", "*** End Patch"
_ADD, _UPDATE, _DELETE, _MOVE = "*** Add File: ", "*** Update File: ", "*** Delete File: ", "*** Move to: "
# `cd <dir> && apply_patch <<'EOF'`: Codex applies the patch in <dir> (apply-patch/src/invocation.rs)
_CD_APPLY = re.compile(r"""(?:^|[;&|(]\s*)cd\s+(?:'([^']*)'|"([^"]*)"|([^\s;&|'"]+))\s*&&\s*(?:apply_patch|applypatch)\b""", re.M)


def parse_patch(text: str) -> list[dict]:
    """[{"op": "add"|"update"|"delete", "path", "text" (add only), "move_to" (update only, or None)}] of every
    "*** Begin Patch" ... "*** End Patch" block in `text` (an apply_patch call, or a shell command that carries one)."""
    hunks, cur, started = [], None, False
    for line in (text or "").splitlines():
        t = line.strip()
        if not started:
            started = t == _BEGIN
            continue
        if t == _END:
            started, cur = False, None
            continue
        if t.startswith(_ADD):
            cur = {"op": "add", "path": t[len(_ADD):], "text": ""}
        elif t.startswith(_UPDATE):
            cur = {"op": "update", "path": t[len(_UPDATE):], "move_to": None}
        elif t.startswith(_DELETE):
            cur = {"op": "delete", "path": t[len(_DELETE):]}
        elif cur is not None and cur["op"] == "add" and line.startswith("+"):
            cur["text"] += line[1:] + "\n"
            continue
        elif cur is not None and cur["op"] == "update" and t.startswith(_MOVE) and cur["move_to"] is None:
            cur["move_to"] = t[len(_MOVE):]
            continue
        else:
            continue
        if cur["path"]:
            hunks.append(cur)
    return hunks


def _patch_source(event: dict):
    """(patch text, folder its relative paths start from) of an apply_patch call, or of a shell command that carries a
    patch: Codex intercepts `apply_patch <<'EOF' ... EOF` (and `cd <dir> && apply_patch ...`) sent through the shell
    and applies it itself, with no second hook event (core/src/tools/handlers/unified_exec/exec_command.rs)."""
    cwd = event.get("cwd") or os.getcwd()
    tool = event.get("tool_name")
    if tool == "apply_patch":
        return _command_text(event.get("tool_input")), cwd
    if tool == "Bash":
        cmd = _command_text(event.get("tool_input"))
        if _BEGIN in cmd:
            m = _CD_APPLY.search(cmd)
            workdir = next((g for g in m.groups() if g is not None), None) if m else None
            return cmd, os.path.join(cwd, os.path.expanduser(workdir)) if workdir else cwd
    return None, cwd


def patch_writes(event: dict) -> list[tuple[str, str | None]]:
    """(absolute path, text after the patch or None) for every file a patch adds, updates, deletes or moves to. Only an
    added file's text is known exactly (its "+" lines); an update or a delete is None, as before."""
    text, base = _patch_source(event)
    if not text:
        return []
    out = []
    for h in parse_patch(text):
        for path in (h["path"], h.get("move_to")):
            if path:
                full = os.path.normpath(os.path.join(base, os.path.expanduser(path)))
                out.append((full, h["text"] if h["op"] == "add" and path == h["path"] else None))
    return out


def patched_files(event: dict) -> list[str]:
    """Every path an apply_patch call (or a patch sent through the shell) adds, updates, deletes or moves to."""
    return [p for p, _ in patch_writes(event)]


def file_write(event: dict, with_text: bool = True):
    """The first patched file (a patch can touch several: hooks/codex_pretooluse.py checks them all via patch_writes).
    The text after the patch is known for an added file only (else None)."""
    writes = patch_writes(event)
    if not writes:
        return None
    path, text = writes[0]
    return path, text if with_text else None, event.get("cwd") or os.getcwd()


# "/aegis" is the guard's Claude Code command; Codex has none. The decision record is where the details are.
DETAILS_HINT = ".aegis/last_review.json"


def _for_codex(text: str) -> str:
    return re.sub(r"(?<![\w./-])/aegis(?![\w/-])", DETAILS_HINT, text or "")


def answer(action: str, reason: str, notice: str = "") -> str | None:
    """deny + reason for a refusal (a CONFIRM arrives here already turned into one: hook_runtime.emit). notice = what
    the person should see: Codex shows a top-level "systemMessage" as a warning, next to a deny or alone (an allow
    that has something to tell the person). Nothing to say -> None (empty output = the call goes on)."""
    notice = _for_codex(notice)
    if action not in ("confirm", "refuse", "ask", "deny"):
        return json.dumps({"systemMessage": notice}, ensure_ascii=False) if action == "allow" and notice else None
    out = {"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "deny",
        "permissionDecisionReason": _for_codex(reason),
    }}
    if notice:
        out["systemMessage"] = notice
    return json.dumps(out, ensure_ascii=False)
