# Scans

Baseline ("before") crypto inventories, taken with
[crypto-inventory-scanner](https://github.com/AccidentalSpaceMan/crypto-inventory-scanner) v0.9.0
**before any migration code was written**. The "after" scans and `cryptoinv diff` output are added in Milestone 3.

| File | What was scanned | Rules |
|---|---|---|
| `joserfc-before.cbom.json` / `.txt` | `src/joserfc` of authlib/joserfc at the commit in `joserfc-before.commit` | built-in |
| `demo-before.cbom.json` / `.txt` | `pqjwt/` (this repo's token service, ES256) | `jose-rules.json` |

## Why `jose-rules.json`?

cryptoinv v0.9.0 grades JWT algorithm names ("ES256", "none", ...) only in JavaScript. A Python app that signs
tokens through joserfc never names a `cryptography` primitive itself, so with the built-in rules the demo scans as
"No cryptography found". That's a false negative: the service depends entirely on ECDSA.

The scanner's grading rules are data, so `tools/make_jose_rules.py` adds detectors for joserfc's key classes
(`ECKey` becomes ECDSA, `AKPKey` becomes ML-DSA, and so on) without changing the scanner:

```
python tools/make_jose_rules.py PATH/TO/cryptoinv/rules.json
cryptoinv scan pqjwt --rules scans/jose-rules.json --cbom scans/demo-before.cbom.json
```

## Triage of the joserfc baseline

The two BROKEN findings in `joserfc-before.txt` are false positives for this code:

- **SHA-1 in RSA-OAEP** (`_rfc7518/jwe_algs.py`): RFC 7518 defines the `RSA-OAEP` algorithm with SHA-1. OAEP doesn't
  depend on collision resistance, which is the property SHA-1 lost.
- **`random.choice(keys)`** (`_keys.py`): this picks which of the caller's own keys to use. The choice isn't a secret,
  so predictable randomness doesn't leak anything.
