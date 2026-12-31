"""Stateful Merkle signature scheme: 2**height Winternitz keys under one root.

The public key is a single 32 byte root. Each signature carries the one time
signature, the leaf index and the authentication path. The signer is stateful:
it never reuses a leaf, and raises when all leaves are spent. This is the same
idea as XMSS, simplified for teaching. It is not a standardized or audited
implementation. Do not use it to protect real data.
"""
import hashlib
import os
from .wots import wots_keygen, wots_sign, wots_pk_from_sig, pk_digest


def _h(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


class MerkleSigner:
    def __init__(self, height: int = 4, seed: bytes | None = None):
        self.height = height
        master = seed if seed is not None else os.urandom(32)
        self._seeds = [_h(master + i.to_bytes(4, "big")) for i in range(2 ** height)]
        self._keys = [wots_keygen(s) for s in self._seeds]
        leaves = [pk_digest(pk) for _, pk in self._keys]
        self._levels = [leaves]
        while len(self._levels[-1]) > 1:
            cur = self._levels[-1]
            self._levels.append([_h(cur[i] + cur[i + 1]) for i in range(0, len(cur), 2)])
        self.root = self._levels[-1][0]
        self.next_index = 0

    @property
    def remaining(self) -> int:
        return 2 ** self.height - self.next_index

    def sign(self, msg: bytes):
        if self.next_index >= 2 ** self.height:
            raise RuntimeError("all one time keys are used")
        i = self.next_index
        self.next_index += 1          # advance state BEFORE returning the signature
        sk, _ = self._keys[i]
        ots = wots_sign(sk, msg)
        path, idx = [], i
        for level in self._levels[:-1]:
            path.append(level[idx ^ 1])
            idx //= 2
        return {"index": i, "ots": ots, "path": path}


def merkle_verify(root: bytes, msg: bytes, sig: dict) -> bool:
    try:
        node = pk_digest(wots_pk_from_sig(sig["ots"], msg))
        idx = sig["index"]
        for sibling in sig["path"]:
            node = _h(node + sibling) if idx % 2 == 0 else _h(sibling + node)
            idx //= 2
        return node == root
    except (KeyError, TypeError, IndexError):
        return False
