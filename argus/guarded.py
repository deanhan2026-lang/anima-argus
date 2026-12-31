# -*- coding: utf-8 -*-
"""
GuardedPipeline — Argus 管道 + 可验证回执 + 叫停开关（2026-12-31）

在不改动既有 DefensePipeline 的前提下，把「判定 → 回执 → 链」接起来：
  * process_input / process_tool_call 返回 {result, receipt}；
  * 若叫停开关处于 engaged，直接 BLOCK 并产回执（不执行原管道）；
  * 回执追加进 ReceiptLog（哈希链），可离线 verify_chain()。
"""

from argus.pipeline import DefensePipeline
from argus.receipt import ReceiptLog, make_receipt
from argus.kill_switch import KillSwitch


def _verdict(result):
    if result.allowed:
        return "ALLOW"
    if result.requires_approval:
        return "REQUIRES_APPROVAL"
    return "BLOCK"


class GuardedPipeline:
    def __init__(self, pipeline=None, receipt_log=None, kill_switch=None,
                 rule_version="argus-0.1", signer=None):
        self.pipeline = pipeline or DefensePipeline()
        self.log = receipt_log          # ReceiptLog | None
        self.ks = kill_switch           # KillSwitch | None
        self.rule_version = rule_version
        self.signer = signer            # {"seed_hex":..., "key_id":...} | None

    # ---- internal ----
    def _emit(self, kind, payload, verdict, risk, findings, extra=None):
        prev = self.log.head() if self.log else ""
        rc = make_receipt(kind, payload, verdict, risk, findings,
                          self.rule_version, prev, extra)
        if self.log:
            rc = self.log.append(rc, signer=self.signer)
        return rc

    def _frozen_receipt(self, kind, payload):
        st = self.ks.status() if self.ks else {}
        return self._emit(kind, payload, "BLOCK", 1.0,
                          [{"reason": "kill_switch_engaged", "state": st}],
                          {"kill_switch": True})

    # ---- public ----
    def process_input(self, text, source="external"):
        payload = {"text": text, "source": source}
        if self.ks and self.ks.engaged():
            return {"result": None, "receipt": self._frozen_receipt("input_check", payload)}
        r = self.pipeline.process_input(text, source)
        rc = self._emit("input_check", payload, _verdict(r), r.risk_score, r.layer_findings)
        return {"result": r, "receipt": rc}

    def process_tool_call(self, tool_name, params, trust_level="untrusted", source_text=None):
        payload = {"tool_name": tool_name, "params": params,
                   "trust_level": trust_level, "source_text": source_text}
        if self.ks and self.ks.engaged():
            return {"result": None, "receipt": self._frozen_receipt("tool_check", payload)}
        r = self.pipeline.process_tool_call(tool_name, params, trust_level, source_text)
        rc = self._emit("tool_check", payload, _verdict(r), r.risk_score, r.layer_findings)
        return {"result": r, "receipt": rc}

    def verify(self, public_hex=None):
        if not self.log:
            return False, 0, ["no receipt log configured"]
        return ReceiptLog.verify_chain(self.log.path, public_hex)
