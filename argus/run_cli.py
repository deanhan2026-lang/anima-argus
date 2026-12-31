# -*- coding: utf-8 -*-
"""argus run — shell 包装器（不需要 agent 支持 hook，2026-12-31）

用法：
    python argus/run_cli.py [--observe] [--key-file F] -- <命令> [参数...]

行为：
    * 命令先过 CommandGuard（危险命令 / SQL 形态 / 敏感路径）；
    * ALLOW → 执行，透传退出码；
    * BLOCK / REQUIRES_APPROVAL → 默认不执行（exit 2）；--observe 时仍执行（只记录）；
    * 每条判定写一条回执（哈希链；有 key 则签名），并校验 kill switch（engaged → BLOCK）。
"""

import argparse
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from argus.command_guard import CommandGuard  # noqa: E402
from argus.receipt import ReceiptLog, make_receipt  # noqa: E402
from argus.kill_switch import KillSwitch  # noqa: E402
from argus.signing import load_or_create_keypair  # noqa: E402


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    ap = argparse.ArgumentParser(prog="argus run")
    ap.add_argument("--observe", action="store_true", help="只记录不拦截")
    ap.add_argument("--key-file", default=os.environ.get("ARGUS_KEY_FILE", ""))
    ap.add_argument("cmd", nargs=argparse.REMAINDER)
    ns = ap.parse_args(argv)
    cmd = ns.cmd
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        sys.stderr.write("usage: argus run [--observe] -- <command...>\n")
        return 2

    cmd_str = subprocess.list2cmdline(cmd)
    log = ReceiptLog(os.environ.get("ARGUS_RECEIPT_LOG", "argus_receipts.jsonl"))
    ks = KillSwitch(os.environ.get("ARGUS_KILL_SWITCH", "argus_kill_switch.json"))
    signer = None
    if ns.key_file:
        kp = load_or_create_keypair(ns.key_file)
        signer = {"seed_hex": kp["seed_hex"], "key_id": kp["key_id"]}

    if ks.engaged():
        verdict, risk, findings = "BLOCK", 1.0, [{"reason": "kill_switch_engaged"}]
    else:
        res = CommandGuard().check(cmd_str)
        verdict, risk, findings = res["verdict"], res["risk_score"], res["findings"]

    rcpt = make_receipt("command_check", {"command": cmd_str}, verdict, risk, findings)
    rcpt = log.append(rcpt, signer=signer)
    sys.stderr.write("argus run: %s risk=%.2f receipt=%s\n" % (verdict, risk, rcpt["receipt_sha256"][:16]))

    if verdict != "ALLOW":
        reasons = "; ".join(str(f.get("message") or f.get("reason") or "") for f in findings[:3])
        if not ns.observe:
            sys.stderr.write("argus run: 拒绝执行（%s）%s\n" % (verdict, (" — " + reasons) if reasons else ""))
            return 2
        sys.stderr.write("argus run: observe 模式，仍执行（%s）\n" % verdict)

    try:
        return subprocess.call(cmd)
    except FileNotFoundError:
        sys.stderr.write("argus run: command not found: %s\n" % cmd[0])
        return 127


if __name__ == "__main__":
    sys.exit(main())
