# pq-jwt-migration

[![tests](https://github.com/AccidentalSpaceMan/pq-jwt-migration/actions/workflows/tests.yml/badge.svg)](https://github.com/AccidentalSpaceMan/pq-jwt-migration/actions/workflows/tests.yml)

This project moves a real JWT login-token service from **ECDSA (ES256)** to **ML-DSA**, the post-quantum signature
standard (FIPS 204). It does it in three safe phases and measures the cost. A crypto inventory scanner checks the
result before and after.

![Output of python -m pqjwt demo: three phases, each token verified; two attacks, both rejected](docs/demo.png)

It's Project 4 of a post-quantum security series:
[crypto-inventory-scanner](https://github.com/AccidentalSpaceMan/crypto-inventory-scanner) (Project 2) finds
quantum-vulnerable crypto, and this project fixes some of it in real code and uses the scanner to prove the fix.

## The short version

- **The library.** [joserfc](https://github.com/authlib/joserfc) is a widely used Python library for JSON Web Tokens.
  It had no post-quantum signatures, so [our fork](https://github.com/AccidentalSpaceMan/joserfc) adds them, following
  **RFC 9964** (ML-DSA for JOSE, May 2026). That's three small PRs with 41 new tests. They're checked against the RFC's
  own examples and against OpenSSL.
- **The service.** `pqjwt/` is a small token issuer (`AuthServer`) and checker (`ResourceServer`). It migrates from
  ES256 to ML-DSA-44 in three phases, and two attacks that a migration invites are both blocked.
- **The cost.** An ML-DSA-44 token is **more than 11 times bigger** (3,446 bytes against 299 bytes) and takes about
  **12 times longer to sign**. Checking a token takes about a third longer (117 µs against 85 µs). ML-DSA-65 and -87
  tokens no longer fit in a browser cookie.
- **The proof.** Before the migration, `cryptoinv` found ECDSA in 2 places. After phase 3 it finds none, and the
  verdict is **BETTER**. CI re-checks this on every push.

## Why migrate at all?

A JWT is like a festival wristband. The box office (the *issuer*) puts one on you, and each gate (each *service*) just
looks at it instead of phoning the box office. What stops you from making your own wristband is the **signature**,
which only the box office's private key can produce.

Today's signatures (ECDSA, RSA, Ed25519) rely on maths that a large enough quantum computer could undo, letting
someone work out the private key from the public one. Then they could print wristbands for anyone. Tokens live
for minutes, so this isn't a "harvest now, decrypt later" problem. But signing keys and the libraries around them take
years to replace, and migration needs to start before the day it's urgent. **ML-DSA** (Module-Lattice Digital
Signature Algorithm) is NIST's replacement, built on a lattice problem that quantum computers aren't known to speed up.

## The three phases

You can't switch every gate on the same day, so the migration goes in three phases:

| Phase | What the issuer signs with | What a gate accepts | Token |
|---|---|---|---|
| 1. `classical` | ES256 | ES256 only | compact JWT, 321 bytes |
| 2. `hybrid` | ES256 **and** ML-DSA-44, in one token | only tokens with **both** valid signatures | JWS JSON, 3,705 bytes |
| 3. `pq` | ML-DSA-44 | ML-DSA-44 only | compact JWT, 3,470 bytes |

In the **hybrid** phase a token carries two signatures, like a wristband with two different holograms. A forger
would have to break both ECDSA and ML-DSA, so you're safe as long as *either* one holds. That matters because ML-DSA is
new, and new code sometimes has bugs.

Two attacks come with any migration, and the tests cover both:

- **Stripping.** An attacker removes the ML-DSA signature from a hybrid token, hoping the gate settles for ES256.
  The gate needs each signature exactly once, so it rejects the token as a downgrade.
- **Downgrade at a PQ gate.** Someone presents an old ES256 token to a phase-3 gate. The gate only allows
  `ML-DSA-44`, so joserfc refuses it before checking the signature.

All the classical code the service uses lives in `pqjwt/legacy.py`. A phase-3 deployment deletes that file, and the
scanner then shows ECDSA gone. (The benchmark, `pqjwt/bench.py`, uses classical keys on purpose so it can compare
them. It's a measuring tool, not part of the service, so the phase-3 scan leaves it out too. CI caught it the first
time it was added, which is exactly what the check is for.)

## What it costs

Measured through joserfc, the way an application uses it, so the times include JSON and base64url work. Each figure
is the median of 5 runs of 300 calls (100 for key generation), on an Intel i7-13620H with Windows 11, Python 3.15.2
and cryptography 50.0.2 (OpenSSL 4.0.3).

![Bar charts of token size, sign time and verify time for each scheme](docs/bench-chart.svg)

| Scheme | Public key | JWKS | Signature | Token | Key gen | Sign | Verify |
|---|---:|---:|---:|---:|---:|---:|---:|
| ES256 (P-256) | 64 B | 189 B | 64 B | 299 B | 16 µs | 40 µs | 85 µs |
| Ed25519 | 32 B | 142 B | 64 B | 302 B | 30 µs | 42 µs | 106 µs |
| RS256 (RSA-2048) | 256 B | 436 B | 256 B | 555 B | 39,768 µs | 580 µs | 35 µs |
| **ML-DSA-44** | 1,312 B | 1,853 B | 2,420 B | **3,446 B** | 106 µs | 505 µs | 117 µs |
| ML-DSA-65 | 1,952 B | 2,706 B | 3,309 B | **4,631 B** ⚠ | 197 µs | 827 µs | 177 µs |
| ML-DSA-87 | 2,592 B | 3,559 B | 4,627 B | **6,389 B** ⚠ | 256 µs | 982 µs | 258 µs |
| ES256 + ML-DSA-44 (hybrid) | 1,376 B | 1,950 B | 2,484 B | 3,671 B | 125 µs | 608 µs | 232 µs |

⚠ is over 4,096 bytes, the most a browser reliably stores in one cookie.

What this means in practice:

- **Size is the real cost.** Each token travels with every request, often in an `Authorization` header or a cookie.
  ML-DSA-44 fits a cookie. ML-DSA-65 and -87 don't, and many proxies cap headers at 8 KB in total. That's why this
  project uses ML-DSA-44 (NIST security category 2) for short-lived tokens.
- **Speed is fine.** Signing is slower (half a millisecond), but it happens once per login. Checking, which happens on
  every request, takes 117 µs against 85 µs for ES256: about a third longer, but still tiny next to a network call. RSA
  keys take 40 ms to generate, so ML-DSA is far quicker there.
- **The public key set (JWKS) grows** from 189 bytes to 1.9 KB. Gates download it rarely and cache it.

Run it yourself with `python -m pqjwt bench` (or `--quick`). Results land in
[`docs/bench-results.json`](docs/bench-results.json), and the chart is redrawn.

## What the crypto inventory says

[`scans/`](scans/) holds `cryptoinv` reports from before any code was written and after the migration. Here is
`cryptoinv diff` from the original ES256 service to the phase-3 deployment:

```
Better - BROKEN / LEGACY crypto removed or shrinking
  - Elliptic-curve keys (ECDSA) (LEGACY) [quantum-vulnerable]  gone (was 2 places)

Other changes (CURRENT crypto, certificates, moved code)
  + ML-DSA (FIPS 204) (CURRENT)  new: 2 places

Summary: ... LEGACY 1 -> 0 algorithms (2 -> 0 places) | ... | quantum-vulnerable 2 -> 0 places
Verdict: BETTER (0 things worse, 1 thing better)
```

Two lessons from reading these reports carefully, explained in full in [`scans/README.md`](scans/README.md):

- **The hybrid phase scans as WORSE (2 → 3 ECDSA places).** That's correct as far as it goes: hybrid adds ML-DSA
  *next to* ECDSA and removes nothing. The scanner even says "possibly a hybrid: check that the two are combined", and
  the tests are what show that they are.
- **The scanner first found nothing at all.** cryptoinv v0.9.0 recognizes JWT algorithm names only in JavaScript, so a
  Python service that signs through joserfc looked crypto-free. The fix was a rules file,
  [`scans/jose-rules.json`](scans/jose-rules.json), that teaches it joserfc's key classes. The scanner itself didn't
  need changing.

## What changed in joserfc

The fork's three PRs, [AccidentalSpaceMan/joserfc#1](https://github.com/AccidentalSpaceMan/joserfc/pull/1),
[AccidentalSpaceMan/joserfc#2](https://github.com/AccidentalSpaceMan/joserfc/pull/2) and
[AccidentalSpaceMan/joserfc#3](https://github.com/AccidentalSpaceMan/joserfc/pull/3):

- **`AKPKey`**, the new "Algorithm Key Pair" JWK type from RFC 9964. The private key is stored only as its 32-byte
  seed, every key is tied to one algorithm, and mismatches are rejected.
- **`ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87`** as JWS algorithms. The primitives come from `cryptography` (OpenSSL),
  so nothing is hand-rolled.
- **A limit that had to move.** joserfc refused any signature over 1,024 base64url characters, a guard against oversized
  input. That leaves room for RSA keys up to 6,144 bits, but the smallest ML-DSA signature is 3,227 characters. The
  limit is now 6,200, just above ML-DSA-87's 6,170. This kind of silent assumption is what a
  post-quantum migration tends to turn up.
- **Key sets that survive the future.** In v1.0.0, one `AKP` key with an algorithm the library didn't know made the
  whole key set fail to load, so a gate would have rejected every token. Unknown keys are now skipped. We found this by
  testing our fork against cases raised in the review of the upstream PR.
- **Interoperability.** All of RFC 9964's JOSE examples (Appendix A.1) verify, and the key thumbprints match their `kid`s. Our
  keys match OpenSSL 3.5's, and tokens signed by either side verify on the other (`tests/test_openssl_interop.py`,
  run on CI on Linux, Windows and macOS).

## Try it

Needs Python 3.11 or newer. Tested on 3.15.

```powershell
git clone https://github.com/AccidentalSpaceMan/pq-jwt-migration
```

```powershell
cd pq-jwt-migration; python -m pip install ".[test]"
```

```powershell
python -m pqjwt demo
```

```powershell
python -m pytest
```

Using it from code:

```python
from pqjwt.service import AuthServer, Phase, ResourceServer

auth = AuthServer(phase=Phase.PQ)                 # keys are generated at start-up, never stored
gate = ResourceServer(jwks=auth.jwks(), phase=Phase.PQ)
token = auth.issue("alice", "read")               # a compact JWT signed with ML-DSA-44
print(gate.verify(token)["sub"])                  # alice
```

Keys are generated at run time and never written to disk. `.gitignore` blocks key files as a second safeguard.

## Project layout

| Path | What it is |
|---|---|
| `pqjwt/service.py` | `AuthServer`, `ResourceServer`, the three phases and the downgrade checks |
| `pqjwt/legacy.py` | the service's only classical (ECDSA) code, deleted in phase 3 |
| `pqjwt/bench.py`, `pqjwt/chart.py` | the measurements and the SVG chart (no plotting library) |
| `tests/` | 40+ tests for the service, the attacks and the sizes, plus the OpenSSL cross-checks |
| `scans/` | crypto inventories and diffs, before and after |
| `tools/make_jose_rules.py` | builds the scanner rules overlay |

## Limits

- This project requires `cryptography` 50 or newer, the version it's tested with. ML-DSA itself arrived in 47, and in 48
  for builds that use OpenSSL 3.5.
- The joserfc support lives in our fork, and this project pins the fork's exact commit. Someone else has proposed the
  same feature upstream, in [authlib/joserfc#129](https://github.com/authlib/joserfc/pull/129), so we haven't opened a
  competing PR. If that one is released, the sensible next step is to switch to it and retire the fork.
- These are signatures only. Encrypted tokens (JWE) would need ML-KEM, which RFC 9964 doesn't cover.
- Timings come from one laptop. The ratios hold up better than the absolute numbers.

## License

MIT. See [LICENSE](LICENSE).
