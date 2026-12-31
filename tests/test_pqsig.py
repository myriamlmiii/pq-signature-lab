import pytest
from pqsig import LamportKey, lamport_verify, wots_keygen, wots_sign, wots_verify, MerkleSigner, merkle_verify


def test_lamport_roundtrip_and_tamper():
    k = LamportKey(b"s" * 32)
    sig = k.sign(b"hello")
    assert lamport_verify(k.public, b"hello", sig)
    assert not lamport_verify(k.public, b"hellp", sig)


def test_lamport_refuses_reuse():
    k = LamportKey()
    k.sign(b"a")
    with pytest.raises(RuntimeError):
        k.sign(b"b")


def test_lamport_wrong_key_fails():
    a, b = LamportKey(b"a" * 32), LamportKey(b"b" * 32)
    assert not lamport_verify(b.public, b"m", a.sign(b"m"))


def test_wots_roundtrip_and_tamper():
    sk, pk = wots_keygen(b"w" * 32)
    sig = wots_sign(sk, b"msg")
    assert wots_verify(pk, b"msg", sig)
    assert not wots_verify(pk, b"msg2", sig)
    bad = list(sig)
    bad[0] = bytes(32)
    assert not wots_verify(pk, b"msg", bad)


def test_wots_checksum_blocks_forward_forgery():
    # Without a checksum, hashing a chain forward would sign a "larger" digit.
    # With it, raising one digit must lower another, which the attacker cannot do.
    from pqsig.wots import _digits
    d1, d2 = _digits(b"one"), _digits(b"two")
    assert not all(x <= y for x, y in zip(d1, d2)) or d1 == d2


def test_merkle_all_leaves_verify_and_state_advances():
    s = MerkleSigner(height=3, seed=b"m" * 32)
    for i in range(8):
        sig = s.sign(f"msg{i}".encode())
        assert sig["index"] == i
        assert merkle_verify(s.root, f"msg{i}".encode(), sig)
    assert s.remaining == 0
    with pytest.raises(RuntimeError):
        s.sign(b"one too many")


def test_merkle_rejects_tamper_and_wrong_root():
    s = MerkleSigner(height=2, seed=b"x" * 32)
    other = MerkleSigner(height=2, seed=b"y" * 32)
    sig = s.sign(b"pay 10")
    assert merkle_verify(s.root, b"pay 10", sig)
    assert not merkle_verify(s.root, b"pay 99", sig)
    assert not merkle_verify(other.root, b"pay 10", sig)
    forged = dict(sig, index=sig["index"] ^ 1)
    assert not merkle_verify(s.root, b"pay 10", forged)
    assert not merkle_verify(s.root, b"pay 10", {})
