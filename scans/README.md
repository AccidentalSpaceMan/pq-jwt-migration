# Scans

Crypto inventories taken with
[crypto-inventory-scanner](https://github.com/AccidentalSpaceMan/crypto-inventory-scanner) v0.9.0. The "before"
scans were taken **before any migration code was written** (Milestone 0); the "after" scans and diffs come from
Milestone 3. Paths in the `.txt` reports are relative to the Project 4 folder.

| File | What was scanned | Rules |
|---|---|---|
| `joserfc-before.*` | `src/joserfc` of authlib/joserfc at `joserfc-before.commit` | built-in |
| `joserfc-after.*` | `src/joserfc` of our fork with RFC 9964 support, at `joserfc-after.commit` | built-in |
| `demo-before.*` | `pqjwt/`: the ES256 token service | `jose-rules.json` |
| `demo-after.*` | `pqjwt/`: the migrated service, which can run all three phases | `jose-rules.json` |
| `demo-phase3.*` | `pqjwt/` without `legacy.py`: what a post-quantum-only deployment ships (CI also leaves out `bench.py`, the benchmark, which uses classical keys on purpose) | `jose-rules.json` |
| `diff-*.txt` | `cryptoinv diff` between the CBOMs above | |

## What the diffs say

**`diff-demo-phase3.txt`: BETTER.** ECDSA is gone (2 places to 0), ML-DSA is new, and quantum-vulnerable places fall
from 2 to 0. The scan itself reports "No quantum-vulnerable public-key crypto found." CI repeats this check on every
push (`--fail-on legacy`).

**`diff-demo-hybrid.txt`: WORSE.** This is expected, and it's a useful lesson about reading tools. In the hybrid phase
nothing classical is removed: ML-DSA is added *next to* ECDSA, and moving the ECDSA code into `legacy.py` grew it from
2 lines to 3. The diff counts places, so it reports "1 thing worse". The scanner does notice what is going on:
"ML-DSA is also used. Possibly a hybrid: check that the two are combined." The tests in `tests/test_service.py` are
what show that they are combined: a hybrid token needs both signatures, and stripping either one is rejected.

**`diff-joserfc.txt`: SAME RISK.** A library that *adds* ML-DSA still offers RSA, ECDSA and EdDSA to its users, so its
classical inventory doesn't shrink; only ML-DSA appears (13 places in `_rfc9964/akp_key.py`). That's why the demo
service, rather than the library, is where the before/after story is told.

## Why `jose-rules.json`?

cryptoinv v0.9.0 grades JWT algorithm names ("ES256", "none", ...) only in JavaScript. A Python app that signs
tokens through joserfc never names a `cryptography` primitive itself, so with the built-in rules the demo scans as
"No cryptography found". That's a false negative: the service depends entirely on ECDSA.

The scanner's grading rules are data, so `tools/make_jose_rules.py` adds detectors for joserfc's key classes
(`ECKey` becomes ECDSA, `AKPKey` becomes ML-DSA, and so on) without changing the scanner:

```
python tools/make_jose_rules.py PATH/TO/cryptoinv/rules.json
cryptoinv scan pqjwt --rules scans/jose-rules.json --cbom scans/demo-before.cbom.json
cryptoinv scan pqjwt --exclude legacy.py --exclude bench.py --rules scans/jose-rules.json --cbom scans/demo-phase3.cbom.json
cryptoinv diff scans/demo-before.cbom.json scans/demo-phase3.cbom.json
```

## Triage of the joserfc baseline

The two BROKEN findings in `joserfc-before.txt` (also in `joserfc-after.txt`) are false positives for this code:

- **SHA-1 in RSA-OAEP** (`_rfc7518/jwe_algs.py`): RFC 7518 defines the `RSA-OAEP` algorithm with SHA-1. OAEP doesn't
  depend on collision resistance, which is the property SHA-1 lost.
- **`random.choice(keys)`** (`_keys.py`): this picks which of the caller's own keys to use. The choice isn't a secret,
  so predictable randomness doesn't leak anything.
