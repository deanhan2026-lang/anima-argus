# -*- coding: utf-8 -*-
"""Ed25519 纯标准库（签名 + 验签），RFC 8032 参考实现（2026-12-31）

用于 Argus 回执签名：没有第三方依赖；签名 = 64B（R || S），seed = 32B。

自测：RFC 8032 Test 1 向量
  seed    = 9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60
  public  = d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a
  message = b""
  sig     = e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155
            5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b
"""

import hashlib

_b = 256
_q = 2 ** 255 - 19
_l = 2 ** 252 + 27742317777372353535851937790883648493


def _H(m):
    return hashlib.sha512(m).digest()


def _inv(x):
    return pow(x, _q - 2, _q)


_d = -121665 * _inv(121666) % _q
_I = pow(2, (_q - 1) // 4, _q)


def _xrecover(y):
    xx = (y * y - 1) * _inv(_d * y * y + 1)
    x = pow(xx, (_q + 3) // 8, _q)
    if (x * x - xx) % _q != 0:
        x = (x * _I) % _q
    if x % 2 != 0:
        x = _q - x
    return x


_By = 4 * _inv(5) % _q
_Bx = _xrecover(_By)
_B = (_Bx % _q, _By % _q)


def _edwards(P, Q):
    x1, y1 = P
    x2, y2 = Q
    x3 = (x1 * y2 + x2 * y1) * _inv(1 + _d * x1 * x2 * y1 * y2) % _q
    y3 = (y1 * y2 + x1 * x2) * _inv(1 - _d * x1 * x2 * y1 * y2) % _q
    return (x3, y3)


def _scalarmult(P, e):
    if e == 0:
        return (0, 1)
    Q = _scalarmult(P, e // 2)
    Q = _edwards(Q, Q)
    if e & 1:
        Q = _edwards(Q, P)
    return Q


def _bit(h, i):
    return (h[i // 8] >> (i % 8)) & 1


def _encodepoint(P):
    x, y = P
    bits = [(y >> i) & 1 for i in range(_b - 1)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(_b // 8))


def _decodepoint(s):
    if len(s) != 32:
        raise ValueError("point must be 32 bytes")
    y = sum(2 ** i * _bit(s, i) for i in range(0, _b - 1))
    x = _xrecover(y)
    if (x & 1) != _bit(s, _b - 1):
        x = _q - x
    P = (x, y)
    if not (-x * x + y * y - 1 - _d * x * x * y * y) % _q == 0:
        raise ValueError("point not on curve")
    return P


def _Hint(m):
    return int.from_bytes(_H(m), "little")


def public_key(seed: bytes) -> bytes:
    """seed(32B) -> public key(32B)"""
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    h = _H(seed)
    a = 2 ** (_b - 2) + sum(2 ** i * _bit(h, i) for i in range(3, _b - 2))
    return _encodepoint(_scalarmult(_B, a))


def sign(message: bytes, seed: bytes) -> bytes:
    """sign message with 32B seed -> 64B signature"""
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    h = _H(seed)
    a = 2 ** (_b - 2) + sum(2 ** i * _bit(h, i) for i in range(3, _b - 2))
    r = _Hint(h[32:64] + message)
    R = _scalarmult(_B, r)
    Rs = _encodepoint(R)
    A = _encodepoint(_scalarmult(_B, a))
    k = _Hint(Rs + A + message)
    S = (r + k * a) % _l
    return Rs + S.to_bytes(32, "little")


def verify(pk: bytes, message: bytes, sig: bytes) -> bool:
    """verify 64B sig against 32B pk."""
    if len(sig) != 64 or len(pk) != 32:
        return False
    try:
        R = _decodepoint(sig[:32])
        A = _decodepoint(pk)
    except Exception:  # noqa: BLE001
        return False
    S = int.from_bytes(sig[32:], "little")
    if S >= _l:
        return False
    h = _Hint(sig[:32] + pk + message)
    return _encodepoint(_scalarmult(_B, S)) == _encodepoint(_edwards(R, _scalarmult(A, h)))
