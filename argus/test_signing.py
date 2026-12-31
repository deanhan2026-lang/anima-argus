# -*- coding: utf-8 -*-
"""Ed25519 回执签名自测（2026-12-31）"""

import json

from argus import _ed25519 as ed
from argus.receipt import ReceiptLog, make_receipt
from argus.signing import generate_keypair, sign_receipt, verify_receipt


def test_rfc8032_vector1():
    seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    pub = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    sig = ("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
           "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    assert ed.public_key(seed).hex() == pub
    assert ed.sign(b"", seed).hex() == sig
    assert ed.verify(bytes.fromhex(pub), b"", bytes.fromhex(sig)) is True
    assert ed.verify(bytes.fromhex(pub), b"x", bytes.fromhex(sig)) is False


def test_receipt_sign_verify():
    kp = generate_keypair()
    rc = make_receipt("input_check", {"text": "hi"}, "ALLOW", 0.0, [])
    signed = sign_receipt(rc, kp["seed_hex"], kp["key_id"])
    assert signed["sig"]["alg"] == "ed25519"
    assert verify_receipt(signed, kp["public_hex"]) is True
    tampered = dict(signed)
    tampered["verdict"] = "BLOCK"
    assert verify_receipt(tampered, kp["public_hex"]) is False


def test_signed_chain_verify(tmp_path):
    kp = generate_keypair()
    log = ReceiptLog(str(tmp_path / "s.jsonl"))
    signer = {"seed_hex": kp["seed_hex"], "key_id": kp["key_id"]}
    log.append(make_receipt("input_check", {"text": "a"}, "ALLOW", 0.0, []), signer=signer)
    log.append(make_receipt("input_check", {"text": "b"}, "BLOCK", 0.8, [{"r": 1}]), signer=signer)
    ok, n, problems = ReceiptLog.verify_chain(log.path, kp["public_hex"])
    assert ok and n == 2, problems
    # 无公钥时链仍自洽
    ok2, n2, _ = ReceiptLog.verify_chain(log.path)
    assert ok2 and n2 == 2
    # 篡改一行 → 签名与链都报
    lines = open(log.path, encoding="utf-8").read().splitlines()
    r = json.loads(lines[0])
    r["verdict"] = "BLOCK"
    lines[0] = json.dumps(r, ensure_ascii=False)
    open(log.path, "w", encoding="utf-8").write("\n".join(lines) + "\n")
    ok3, _, problems3 = ReceiptLog.verify_chain(log.path, kp["public_hex"])
    assert not ok3 and problems3
