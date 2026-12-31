# -*- coding: utf-8 -*-
"""Receipt / GuardedPipeline / KillSwitch 自测（2026-12-31）"""

import json
import os

from argus.receipt import ReceiptLog, make_receipt, digest
from argus.guarded import GuardedPipeline
from argus.kill_switch import KillSwitch


def test_receipt_chain_ok(tmp_path):
    log = ReceiptLog(str(tmp_path / "r.jsonl"))
    a = log.append(make_receipt("input_check", {"text": "hi"}, "ALLOW", 0.0, []))
    b = log.append(make_receipt("tool_check", {"tool": "read_file"}, "BLOCK", 0.9, [{"x": 1}]))
    assert a["prev_receipt_sha256"] == ""
    assert b["prev_receipt_sha256"] == a["receipt_sha256"]
    ok, n, problems = ReceiptLog.verify_chain(log.path)
    assert ok and n == 2 and problems == []


def test_receipt_tamper_detected(tmp_path):
    log = ReceiptLog(str(tmp_path / "r.jsonl"))
    log.append(make_receipt("input_check", {"text": "hi"}, "ALLOW", 0.0, []))
    p = log.path
    lines = open(p, encoding="utf-8").read().splitlines()
    r = json.loads(lines[0])
    r["verdict"] = "BLOCK"  # 篡改
    open(p, "w", encoding="utf-8").write(json.dumps(r, ensure_ascii=False) + "\n")
    ok, n, problems = ReceiptLog.verify_chain(p)
    assert not ok and problems


def test_guarded_pipeline_receipts(tmp_path):
    log = ReceiptLog(str(tmp_path / "g.jsonl"))
    g = GuardedPipeline(receipt_log=log)
    out1 = g.process_input("你好，今天天气怎么样？", "user")
    assert out1["receipt"]["verdict"] == "ALLOW"
    out2 = g.process_tool_call("execute_command", {"command": "rm -rf /"}, "untrusted")
    assert out2["receipt"]["verdict"] in ("BLOCK", "REQUIRES_APPROVAL")
    ok, n, _ = g.verify()
    assert ok and n == 2


def test_kill_switch_blocks(tmp_path):
    ks = KillSwitch(str(tmp_path / "ks.json"))
    log = ReceiptLog(str(tmp_path / "k.jsonl"))
    g = GuardedPipeline(receipt_log=log, kill_switch=ks)
    assert g.process_input("hello", "user")["receipt"]["verdict"] == "ALLOW"
    ks.engage("test stop", by="boss")
    assert ks.engaged()
    out = g.process_input("hello", "user")
    assert out["receipt"]["verdict"] == "BLOCK"
    assert out["receipt"]["extra"]["kill_switch"] is True
    ks.release(by="boss")
    assert not ks.engaged()
    assert g.process_input("hello", "user")["receipt"]["verdict"] == "ALLOW"
