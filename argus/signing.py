# -*- coding: utf-8 -*-
"""Argus 回执签名（Ed25519）— 2026-12-31

用途：
  * 给回执加 `sig`：sign(canonical_json(receipt 去掉 sig)) 的 64B Ed25519 签名；
  * 密钥文件（JSON）默认 ./argus_key.json：{alg, seed_hex, public_hex, key_id}
  * 验签：只需 public_hex。
"""

import json
import os
import secrets

from argus.receipt import canonical_json
from argus import _ed25519 as _ed


def generate_keypair():
    seed = secrets.token_bytes(32)
    pub = _ed.public_key(seed)
    return {
        "alg": "ed25519",
        "seed_hex": seed.hex(),
        "public_hex": pub.hex(),
        "key_id": "k-" + pub.hex()[:16],
    }


def load_or_create_keypair(path):
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    kp = generate_keypair()
    d = os.path.dirname(os.path.abspath(path))
    if d and not os.path.isdir(d):
        os.makedirs(d, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(kp, f, ensure_ascii=False, indent=1)
    return kp


def _msg(receipt):
    body = {k: v for k, v in receipt.items() if k != "sig"}
    return canonical_json(body).encode("utf-8")


def sign_receipt(receipt, seed_hex, key_id=""):
    sig = _ed.sign(_msg(receipt), bytes.fromhex(seed_hex))
    out = dict(receipt)
    out["sig"] = {"alg": "ed25519", "key_id": key_id, "sig_hex": sig.hex()}
    return out


def verify_receipt(receipt, public_hex):
    sig = receipt.get("sig")
    if not isinstance(sig, dict) or sig.get("alg") != "ed25519":
        return False
    try:
        return _ed.verify(bytes.fromhex(public_hex), _msg(receipt), bytes.fromhex(sig.get("sig_hex", "")))
    except Exception:  # noqa: BLE001
        return False
