"""Winternitz one time signature (w = 16) over SHA-256, with a checksum.

Signatures are about 4 times smaller than Lamport for the same hash. The checksum
stops an attacker from forging by hashing signature chains forward.
"""
import hashlib
import os

W = 16
LOG_W = 4
LEN1 = 64                       # 256 bits / 4 bits per digit
LEN2 = 3                        # checksum digits: max checksum 64*15 = 960 < 16**3
LEN = LEN1 + LEN2


def _h(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def _chain(x: bytes, start: int, steps: int, idx: int) -> bytes:
    for j in range(start, start + steps):
        x = _h(x + bytes([idx, j]))
    return x


def _digits(msg: bytes) -> list[int]:
    d = _h(msg)
    out = []
    for byte in d:
        out += [byte >> 4, byte & 15]
    csum = sum(W - 1 - v for v in out)
    out += [(csum >> 8) & 15, (csum >> 4) & 15, csum & 15]
    return out


def wots_keygen(seed: bytes | None = None):
    seed = seed if seed is not None else os.urandom(32)
    sk = [_h(seed + bytes([i])) for i in range(LEN)]
    pk = [_chain(sk[i], 0, W - 1, i) for i in range(LEN)]
    return sk, pk


def wots_sign(sk: list[bytes], msg: bytes) -> list[bytes]:
    return [_chain(sk[i], 0, d, i) for i, d in enumerate(_digits(msg))]


def wots_pk_from_sig(sig: list[bytes], msg: bytes) -> list[bytes]:
    return [_chain(s, d, W - 1 - d, i) for i, (s, d) in enumerate(zip(sig, _digits(msg)))]


def wots_verify(pk: list[bytes], msg: bytes, sig: list[bytes]) -> bool:
    return len(sig) == LEN and wots_pk_from_sig(sig, msg) == pk


def pk_digest(pk: list[bytes]) -> bytes:
    return _h(b"".join(pk))
