# -*- coding: utf-8 -*-
"""
Argus 叫停开关（kill switch）— 2026-12-31

对应灵元「任一人可喊停」的执行层落地件：
  * 一个 JSON 状态文件，存在且 engaged=true 即视为「已冻结」；
  * 任何进程调用 engaged() 即可感知（跨进程、无依赖、可被外部写入）；
  * engage(reason, by) 写状态并留痕（at / by / reason），release(by) 解除并留痕。
"""

import json
import os
from datetime import datetime, timezone, timedelta

CST = timezone(timedelta(hours=8))


def _now():
    return datetime.now(CST).isoformat(timespec="seconds")


class KillSwitch:
    def __init__(self, path):
        self.path = path

    def engaged(self):
        try:
            with open(self.path, encoding="utf-8") as f:
                st = json.load(f)
            return bool(st.get("engaged"))
        except FileNotFoundError:
            return False
        except Exception:  # noqa: BLE001
            # 状态文件损坏 → 保守按冻结处理（fail-closed）
            return True

    def status(self):
        try:
            with open(self.path, encoding="utf-8") as f:
                return json.load(f)
        except Exception:  # noqa: BLE001
            return {"engaged": False, "note": "no state file"}

    def engage(self, reason="manual stop", by="unknown"):
        d = os.path.dirname(os.path.abspath(self.path))
        if d and not os.path.isdir(d):
            os.makedirs(d, exist_ok=True)
        st = {"engaged": True, "reason": reason, "by": by, "at": _now()}
        with open(self.path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(st, f, ensure_ascii=False)
        return st

    def release(self, by="unknown"):
        d = os.path.dirname(os.path.abspath(self.path))
        if d and not os.path.isdir(d):
            os.makedirs(d, exist_ok=True)
        st = {"engaged": False, "reason": "released", "by": by, "at": _now()}
        with open(self.path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(st, f, ensure_ascii=False)
        return st
