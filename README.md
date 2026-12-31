# pq-signature-lab

A small, tested Python lab for hash based signatures, built to understand what changes when a quantum computer breaks ECDSA. It implements three schemes from scratch and compares them with ECDSA P-256 and Ed25519.

I built it in December 2026 while studying how quantum attacks affect blockchain signatures for my capstone work at Al Akhawayn University. It is a learning project. It is not audited and must not protect real data. For real use, look at the standardized schemes (NIST FIPS 205 SLH-DSA, or XMSS and LMS from RFC 8391 and RFC 8554).

## What is inside

| Scheme | File | Idea |
| --- | --- | --- |
| Lamport | `pqsig/lamport.py` | One time signature. Reveals one hash per message bit. Refuses to sign twice. |
| Winternitz (w = 16) | `pqsig/wots.py` | One time signature with hash chains and a checksum. About 4 times smaller than Lamport. |
| Merkle scheme | `pqsig/merkle.py` | Many Winternitz keys under one 32 byte public key. Stateful, like XMSS, and it never reuses a leaf. |

## Why it matters

Shor's algorithm would let a large quantum computer recover ECDSA private keys from public keys. Hash based signatures only rely on the hash function, where the best known quantum attack (Grover) gives a square root speedup, so a 256 bit hash keeps a large margin. The price is size and state, which the benchmark shows.

## Results

Measured on a cloud Linux machine, Python 3.13, no tuning (`python -m pqsig.bench`, saved in `bench_output.txt`):

| Scheme | Public key (bytes) | Signature (bytes) | Verify (ms) |
| --- | --- | --- | --- |
| ECDSA P-256 | 64 | about 72 | 0.08 |
| Ed25519 | 32 | 64 | 0.12 |
| Lamport (one time) | 16384 | 8192 | 0.16 |
| Winternitz w=16 (one time) | 2144 | 2144 | 0.35 |
| Merkle height 4 (16 signatures) | 32 | 2276 | 0.36 |
| Merkle height 6 (64 signatures) | 32 | 2340 | 0.36 |

Reading it: a Merkle signature is about 35 times larger than Ed25519 and can be used only a fixed number of times, but the public key stays at 32 bytes. Signing time for Merkle in the benchmark is dominated by building the key tree, so it is not a fair signing speed.

## Run it

```
pip install -r requirements.txt pytest
pytest -q
python -m pqsig.bench
```

```python
from pqsig import MerkleSigner, merkle_verify

signer = MerkleSigner(height=4)
sig = signer.sign(b"hello")
print(merkle_verify(signer.root, b"hello", sig))   # True
print(signer.remaining)                            # 15 signatures left
```

## What the tests check

- Round trips for all three schemes, and rejection of changed messages, wrong keys and damaged signatures.
- Lamport refuses a second signature. Merkle refuses to sign after its last leaf.
- Every Merkle leaf verifies, and a swapped leaf index fails.
- The Winternitz checksum property that blocks forward hashing forgeries.

## Limits, stated plainly

- Not constant time, not audited, no side channel protection.
- Merkle state is only kept in memory. A real deployment must persist the index safely, because reusing a leaf breaks security.
- No hypertrees, no tweakable hash addressing and no multi target protections as in the standards.

## About the code

I built this with the help of an AI assistant. The tests and the benchmark numbers above come from real runs of the code in this repository.

MIT licensed.
