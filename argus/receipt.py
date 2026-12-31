# -*- coding: utf-8 -*-
"""
Argus 可验证回执（receipt）— 2026-12-31

设计目标（对应灵元 DVEF「可审计 + 可复算」）：
  * 每次判定（输入安检 / 工具调用安检 / 沙箱执行）产出一条规范化 JSON 回执；
  * 回执含 input_digest（canonical JSON 的 SHA-256）、verdict、risk_score、
    findings_digest、rule_version、prev_receipt_sha256；
  * receipt_sha256 = SHA-256(canonical_json(去掉 receipt_sha256 字段的回执))；
  * ReceiptLog 追加写 JSONL，逐条 prev 链接，verify_chain() 可离线复算。

说明：这是「判定回执」，不是密码学签名；签名升级（Ed25519）留接口，当前不签。
"""

import hashlib
import json
import os
from datetime import datetime, timezone, timedelta

CST = timezone(timedelta(hours=8))
SCHEMA = "argus-receipt/0.1"


def canonical_json(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def digest(obj):
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def _now_iso():
    return datetime.now(CST).isoformat(timespec="seconds")


def make_receipt(kind, payload, verdict, risk_score=0.0, findings=None,
                 rule_version="argus-0.1", prev_receipt_sha256="", extra=None):
    """构造一条回执（不落盘）。verdict ∈ ALLOW / BLOCK / REQUIRES_APPROVAL。"""
    core = {
        "schema": SCHEMA,
        "kind": kind,
        "rule_version": rule_version,
        "issued_at": _now_iso(),
        "input_digest": digest(payload),
        "verdict": verdict,
        "risk_score": round(float(risk_score), 4),
        "findings_digest": digest(findings if findings is not None else []),
        "prev_receipt_sha256": prev_receipt_sha256,
    }
    if extra:
        core["extra"] = extra
    core["receipt_sha256"] = digest(core)
    return core


class ReceiptLog:
    """追加式回执链（JSONL）。"""

    def __init__(self, path):
        self.path = path
        d = os.path.dirname(os.path.abspath(path))
        if d and not os.path.isdir(d):
            os.makedirs(d, exist_ok=True)
        self._head = self._load_head()

    def _load_head(self):
        if not os.path.exists(self.path):
            return ""
        last = ""
        with open(self.path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    last = json.loads(line).get("receipt_sha256", "")
        return last

    def head(self):
        return self._head

    def append(self, receipt, signer=None):
        """把回执接到链尾（填 prev 并重算 receipt_sha256），返回写入的回执。
        signer: 可选 {"seed_hex":..., "key_id":...} → 追加 Ed25519 签名 sig。"""
        body = {k: v for k, v in receipt.items() if k not in ("receipt_sha256", "sig")}
        body["prev_receipt_sha256"] = self._head
        body["receipt_sha256"] = digest(body)
        if signer:
            from argus.signing import sign_receipt  # 延迟导入避免循环
            body = sign_receipt(body, signer["seed_hex"], signer.get("key_id", ""))
        with open(self.path, "a", encoding="utf-8", newline="\n") as f:
            f.write(canonical_json(body) + "\n")
        self._head = body["receipt_sha256"]
        return body

    @staticmethod
    def verify_chain(path, public_hex=None):
        """离线复算：返回 (ok, n, problems)。
        public_hex 给出时：强制每条必须有有效 Ed25519 签名（sig）。"""
        problems = []
        n = 0
        prev = ""
        if not os.path.exists(path):
            return False, 0, ["file not found"]
        with open(path, encoding="utf-8") as f:
            for i, line in enumerate(f, 1):
                if not line.strip():
                    continue
                try:
                    r = json.loads(line)
                except Exception as e:  # noqa: BLE001
                    problems.append("line %d: bad json (%s)" % (i, e))
                    continue
                n += 1
                body = {k: v for k, v in r.items() if k not in ("receipt_sha256", "sig")}
                if digest(body) != r.get("receipt_sha256"):
                    problems.append("line %d: receipt_sha256 mismatch" % i)
                if r.get("prev_receipt_sha256", "") != prev:
                    problems.append("line %d: prev mismatch" % i)
                if public_hex:
                    from argus.signing import verify_receipt
                    if not verify_receipt(r, public_hex):
                        problems.append("line %d: signature missing/invalid" % i)
                prev = r.get("receipt_sha256", "")
        return (len(problems) == 0), n, problems
