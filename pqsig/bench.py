"""Size and speed comparison. Run: python -m pqsig.bench"""
import time
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives import hashes
from . import LamportKey, lamport_verify, wots_keygen, wots_sign, wots_verify, MerkleSigner, merkle_verify

MSG = b"transfer 10 units to account 42"


def timeit(fn, n=20):
    t = time.perf_counter()
    for _ in range(n):
        fn()
    return (time.perf_counter() - t) / n * 1000


def main():
    rows = []
    # classical
    k = ec.generate_private_key(ec.SECP256R1()); sig = k.sign(MSG, ec.ECDSA(hashes.SHA256())); pub = k.public_key()
    rows.append(("ECDSA P-256", 64, len(sig), timeit(lambda: k.sign(MSG, ec.ECDSA(hashes.SHA256()))),
                 timeit(lambda: pub.verify(sig, MSG, ec.ECDSA(hashes.SHA256())))))
    e = ed25519.Ed25519PrivateKey.generate(); es = e.sign(MSG); ep = e.public_key()
    rows.append(("Ed25519", 32, len(es), timeit(lambda: e.sign(MSG)), timeit(lambda: ep.verify(es, MSG))))
    # Lamport
    lk = LamportKey(); ls = lk.sign(MSG)
    rows.append(("Lamport (one time)", 64 * 256, 32 * 256, None, timeit(lambda: lamport_verify(lk.public, MSG, ls))))
    # WOTS
    sk, pk = wots_keygen(); ws = wots_sign(sk, MSG)
    rows.append(("WOTS w=16 (one time)", 32 * len(pk), 32 * len(ws), timeit(lambda: wots_sign(sk, MSG)),
                 timeit(lambda: wots_verify(pk, MSG, ws))))
    # Merkle h=4 (16 signatures) and h=6
    for h in (4, 6):
        s = MerkleSigner(height=h); sg = s.sign(MSG)
        size = 32 * len(sg["ots"]) + 32 * len(sg["path"]) + 4
        rows.append((f"Merkle h={h} ({2**h} sigs)", 32, size, timeit(lambda: MerkleSigner(height=h, seed=b"b" * 32).sign(MSG), 3),
                     timeit(lambda: merkle_verify(s.root, MSG, sg))))
    print(f"{'scheme':26}{'public key B':>14}{'signature B':>14}{'sign ms':>10}{'verify ms':>11}")
    for n, p, s, a, v in rows:
        sign = "n/a" if a is None else f"{a:.2f}"
        print(f"{n:26}{p:>14}{s:>14}{sign:>10}{v:>11.3f}")
    print("\nMerkle sign time includes building the whole key tree (key generation). Lamport signing only reveals stored values, so no sign time is shown. Python, no tuning.")


if __name__ == "__main__":
    main()
