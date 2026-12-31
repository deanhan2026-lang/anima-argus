# -*- coding: utf-8 -*-
"""Argus 命令守卫（供 shell wrapper 用，2026-12-31）

与 ToolCallValidator.validate 的差别：不把「execute_command 属高风险动作」当审批理由
（否则每条命令都要审批、无法做 wrapper），只看三类具体发现：
危险命令 / SQL 注入形态 / 敏感路径。

verdict: ALLOW (<0.35) / REQUIRES_APPROVAL (0.35~0.7) / BLOCK (>=0.7)
"""

from argus.tool_validator import ToolCallValidator


class CommandGuard:
    def __init__(self, max_risk: float = 0.7):
        self.v = ToolCallValidator(max_risk_score=max_risk)
        self.max_risk = max_risk

    def check(self, command):
        params = {"command": command}
        findings = []
        findings += self.v._check_dangerous_commands("execute_command", params)
        findings += self.v._check_sql_injection("execute_sql", {"query": command})
        findings += self.v._check_path_traversal("read_file", {"path": command})
        risk = self.v._calculate_risk(findings)
        if risk >= self.max_risk:
            verdict = "BLOCK"
        elif risk >= self.max_risk * 0.5:
            verdict = "REQUIRES_APPROVAL"
        else:
            verdict = "ALLOW"
        return {"verdict": verdict, "risk_score": risk, "findings": findings}
