"""Build scans/jose-rules.json: cryptoinv's built-in rules plus joserfc detectors.

Why: cryptoinv v0.9.0 grades JWT algorithm names ("ES256", "none", ...) only in
JavaScript. Python code that signs tokens through joserfc names no
``cryptography`` primitive itself, so the scanner sees nothing. Grading rules
are data, so we add detectors for joserfc's key classes instead of patching
the scanner.

Usage:  python tools/make_jose_rules.py PATH/TO/cryptoinv/rules.json
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "scans" / "jose-rules.json"

# joserfc key classes -> cryptoinv algorithm ids. The key class decides the
# signature family, so it is the most reliable signal in Python code.
JOSERFC_DETECTORS = [
    {"match": "joserfc.jwk.ECKey", "algorithm": "ECC"},
    {"match": "joserfc.jwk.RSAKey", "algorithm": "RSA"},
    {"match": "joserfc.jwk.OKPKey", "algorithm": "ED25519"},
    {"match": "joserfc.jwk.OctKey", "algorithm": "HMAC"},
    {"match": "joserfc.jwk.AKPKey", "algorithm": "MLDSA"},  # RFC 9964, added in Milestone 1
]


def main(base: str) -> None:
    rules = json.loads(Path(base).read_text(encoding="utf-8"))
    known = {d["match"] for d in rules["detectors"]}
    rules["detectors"] += [d for d in JOSERFC_DETECTORS if d["match"] not in known]
    rules["description"] += " Extended by pq-jwt-migration/tools/make_jose_rules.py with joserfc key-class detectors."
    OUT.write_text(json.dumps(rules, indent=1) + "\n", encoding="utf-8")
    print(f"wrote {OUT} ({len(rules['detectors'])} detectors)")


if __name__ == "__main__":
    main(sys.argv[1])
