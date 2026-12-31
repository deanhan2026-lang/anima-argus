# -*- coding: utf-8 -*-
"""hook_cli 自测（2026-12-31）"""

import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLI = os.path.join(ROOT, "argus", "hook_cli.py")


def _run(ev, tmp_path):
    env = dict(os.environ)
    env["ARGUS_RECEIPT_LOG"] = str(tmp_path / "r.jsonl")
    env["ARGUS_KILL_SWITCH"] = str(tmp_path / "k.json")
    p = subprocess.run([sys.executable, "-X", "utf8", CLI], input=json.dumps(ev),
                       capture_output=True, text=True, env=env)
    rc = json.loads(p.stdout.strip().splitlines()[-1]) if p.stdout.strip() else None
    return p.returncode, rc


def test_hook_allow_read(tmp_path):
    code, rc = _run({"tool_name": "Read", "tool_input": {"path": "docs/readme.md"}}, tmp_path)
    assert code == 0 and rc["verdict"] == "ALLOW"


def test_hook_blocks_dangerous_bash(tmp_path):
    code, rc = _run({"tool_name": "Bash", "tool_input": {"command": "rm -rf /"}}, tmp_path)
    assert code == 2 and rc["verdict"] in ("BLOCK", "REQUIRES_APPROVAL")


def test_hook_kill_switch(tmp_path):
    ks = tmp_path / "k.json"
    ks.write_text(json.dumps({"engaged": True, "reason": "test"}), encoding="utf-8")
    code, rc = _run({"tool_name": "Read", "tool_input": {"path": "docs/readme.md"}}, tmp_path)
    assert code == 2 and rc["verdict"] == "BLOCK"
