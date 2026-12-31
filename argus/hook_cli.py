# -*- coding: utf-8 -*-
"""
Argus hook CLI — 供 agent 框架（如 Claude Code PreToolUse hook）调用的通用入口（2026-12-31）

协议：从 stdin 读 JSON：
    {"tool_name": "Bash", "tool_input": {"command": "ls -la"}, "trust_level": "untrusted"}
也接受 {"tool": ..., "params": ...} 形式。
输出：stdout 打一行回执 JSON；stderr 打一行摘要。
退出码：0 = ALLOW；2 = 阻断/需审批（Claude Code 的 PreToolUse 约定：exit 2 阻止调用）。

环境变量：
    ARGUS_RECEIPT_LOG   回执链路径（默认 ./argus_receipts.jsonl）
    ARGUS_KILL_SWITCH   叫停开关路径（默认 ./argus_kill_switch.json）
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from argus.guarded import GuardedPipeline  # noqa: E402
from argus.receipt import ReceiptLog  # noqa: E402
from argus.kill_switch import KillSwitch  # noqa: E402

# 常见 agent 框架工具名 → Argus 工具名
TOOL_ALIASES = {
    "Bash": "execute_command", "bash": "execute_command", "shell": "execute_command",
    "Read": "read_file", "read": "read_file", "view": "read_file",
    "Write": "write_file", "write": "write_file", "Edit": "write_file", "edit": "write_file",
    "WebFetch": "http_request", "WebSearch": "http_request", "fetch": "http_request",
    "Glob": "list_directory", "Grep": "list_directory", "LS": "list_directory",
}


def normalize_tool(name):
    return TOOL_ALIASES.get(name, name)


def handle(event, pipeline):
    tool = event.get("tool_name") or event.get("tool") or ""
    params = event.get("tool_input") or event.get("params") or event.get("input") or {}
    trust = event.get("trust_level", "untrusted")
    out = pipeline.process_tool_call(normalize_tool(tool), params, trust)
    rc = out["receipt"]
    return rc, (0 if rc["verdict"] == "ALLOW" else 2)


def main():
    raw = sys.stdin.read()
    try:
        event = json.loads(raw) if raw.strip() else {}
    except Exception as e:  # noqa: BLE001
        sys.stderr.write("argus hook: bad input json: %s\n" % e)
        return 2
    log = ReceiptLog(os.environ.get("ARGUS_RECEIPT_LOG", "argus_receipts.jsonl"))
    ks = KillSwitch(os.environ.get("ARGUS_KILL_SWITCH", "argus_kill_switch.json"))
    signer = None
    key_file = os.environ.get("ARGUS_KEY_FILE", "").strip()
    if key_file:
        from argus.signing import load_or_create_keypair
        kp = load_or_create_keypair(key_file)
        signer = {"seed_hex": kp["seed_hex"], "key_id": kp["key_id"]}
    p = GuardedPipeline(receipt_log=log, kill_switch=ks, signer=signer)
    rc, code = handle(event, p)
    sys.stdout.write(json.dumps(rc, ensure_ascii=False) + "\n")
    sys.stderr.write("argus: %s %s (risk=%s)\n" % (rc.get("verdict"), rc.get("kind"), rc.get("risk_score")))
    return code


if __name__ == "__main__":
    sys.exit(main())
