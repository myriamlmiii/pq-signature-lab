"""Lamport one time signature over SHA-256.

A key pair may sign exactly one message. Signing a second message reveals more of
the secret key and makes forgery easier, so LamportKey refuses to sign twice.
"""
import hashlib
import os

N = 32          # bytes per hash
BITS = 256      # bits in the message digest


def _h(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def _bits(msg: bytes):
    d = _h(msg)
    for byte in d:
        for i in range(7, -1, -1):
            yield (byte >> i) & 1


class LamportKey:
    def __init__(self, seed: bytes | None = None):
        seed = seed if seed is not None else os.urandom(N)
        # sk[i][b] derived from the seed so the secret key stays small
        self._sk = [[_h(seed + bytes([i >> 8, i & 255, b])) for b in (0, 1)] for i in range(BITS)]
        self.public = [[_h(x) for x in pair] for pair in self._sk]
        self._used = False

    def public_bytes(self) -> bytes:
        return b"".join(x for pair in self.public for x in pair)

    def sign(self, msg: bytes) -> list[bytes]:
        if self._used:
            raise RuntimeError("Lamport key already used: signing twice leaks the secret key")
        self._used = True
        return [self._sk[i][b] for i, b in enumerate(_bits(msg))]


def lamport_verify(public: list[list[bytes]], msg: bytes, sig: list[bytes]) -> bool:
    if len(sig) != BITS:
        return False
    return all(_h(s) == public[i][b] for i, (s, b) in enumerate(zip(sig, _bits(msg))))
