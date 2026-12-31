# -*- coding: utf-8 -*-
"""argus run（shell wrapper）自测（2026-12-31）"""

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLI = os.path.join(ROOT, "argus", "run_cli.py")


def _run(args, tmp_path):
    env = dict(os.environ)
    env["ARGUS_RECEIPT_LOG"] = str(tmp_path / "r.jsonl")
    env["ARGUS_KILL_SWITCH"] = str(tmp_path / "k.json")
    return subprocess.run([sys.executable, "-X", "utf8", CLI] + args,
                          capture_output=True, text=True, env=env)


def test_run_allows_benign(tmp_path):
    p = _run(["--", sys.executable, "-c", "print('hello-argus')"], tmp_path)
    assert p.returncode == 0 and "hello-argus" in p.stdout


def test_run_blocks_dangerous(tmp_path):
    # 含 rm -rf 的命令：应在执行前被拦，绝不真跑
    p = _run(["--", "rm", "-rf", "/path/that/does/not/exist-argus-test"], tmp_path)
    assert p.returncode == 2


def test_run_observe_still_executes(tmp_path):
    p = _run(["--observe", "--", sys.executable, "-c", "print('rm -rf /')"], tmp_path)
    assert p.returncode == 0 and "rm -rf /" in p.stdout
