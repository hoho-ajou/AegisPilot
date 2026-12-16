"""The agent's message: one instruction per verdict, the rules that held the package by name with what each means, and a
version to use instead when the guard knows one - no message of its own per rule (run: python3 tests/test_case_by_rule.py)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "guard"))
from output import render as R  # noqa: E402


def rec(verdict, rules, advice=None):
    return {"package": "p", "version": "1", "verdict": verdict, "verdict_rules": rules, "evidence": [{"rule": "keyword"}], "advice": advice or {}}


CASES = [
    ("BLOCK", ["download_exec@import"], "download_exec@import: runs downloaded content when it is imported"),
    ("BLOCK", ["known_malicious"], "known_malicious: OSV records this release as malicious code"),
    ("BLOCK", ["policy_deny"], "policy_deny: on the deny list of the organization or project"),
    ("NEEDS_HUMAN_REVIEW", ["install_process@install"], "install_process@install: runs an external command when it is installed"),
    ("NEEDS_HUMAN_REVIEW", ["wipe@call"], "wipe@call: deletes the user's or the system's files only when code calls that part"),
    ("NEEDS_HUMAN_REVIEW", ["not_analyzed@import"], "not_analyzed@import:"),
    ("NEEDS_HUMAN_REVIEW", ["ml_score"], "ml_score: the ML model rates it like known malicious packages"),
    ("NEEDS_HUMAN_REVIEW", ["install_hook_with_keywords"], "install_hook_with_keywords: setup.py takes over the install"),
    ("NEEDS_HUMAN_REVIEW", ["osv_unavailable"], "osv_unavailable: the vulnerability DB (OSV) could not be reached (tried 3 times)"),
]
for verdict, rules, words in CASES:
    text = R.auto_reason(rec(verdict, rules))
    assert words in text, (rules, text)
    first, head = text.splitlines()[0], "\n".join(text.splitlines()[:2])
    assert first in ("[AegisPilot] BLOCK — auto mode.", "[AegisPilot] REVIEW — auto mode."), first   # the line the person sees
    if verdict == "BLOCK":
        assert "Do not install this version" in head and "no ack" in head, head
    else:
        assert "the same install is refused again" in head and "Decide from" not in head, head
# an npm fix is a quoted npm range: unquoted, `>=` is a shell redirect
from review_report import suggested_version  # noqa: E402
npm_rec = {"package": "lodash", "version": "4.17.15", "verdict": "NEEDS_HUMAN_REVIEW", "ecosystem": "npm", "advice": {"fix_version": "4.17.21"}}
assert suggested_version(npm_rec)[0] == '"lodash@>=4.17.21"', suggested_version(npm_rec)
assert suggested_version({**npm_rec, "ecosystem": "pypi", "package": "pyyaml", "advice": {"fix_version": "5.4"}})[0] == "pyyaml>=5.4"

# Many held packages (dive-mri 2.0.0: 26 held, 25 because OSV could not be reached, one with a wipe finding): the behavior
# finding is listed with its rule, the rest are named, every one is in the data block, and no package is dropped.
many = [{"package": f"dep{i}", "version": "1", "verdict": "NEEDS_HUMAN_REVIEW", "verdict_rules": ["osv_unavailable"], "advice": {}}
        for i in range(25)]
wiper = {"package": "dive-mri", "version": "2.0.0", "verdict": "NEEDS_HUMAN_REVIEW", "verdict_rules": ["osv_unavailable", "wipe@call"], "advice": {}}
text = R.auto_reason(many[0], many[1:12] + [wiper] + many[12:])
held_part = text.split("Next step:")[0]
assert "wipe@call:" in held_part and held_part.index("dive-mri 2.0.0") < held_part.index("dep0 1"), held_part
data = text.split("```text\n", 1)[1]
assert all(f"dep{i}|1|" in data for i in range(25)) and "dive-mri|2.0.0|REVIEW|osv_unavailable,wipe@call" in data, data
assert "17 more held package(s)" in held_part and "the other 17 held package(s)" in text, text
assert "the same for the other" in R.user_question([wiper] + many), R.user_question([wiper] + many)
print("case_by_rule: all cases passed")
