"""A tiny token service, migrated from ECDSA to post-quantum ML-DSA.

Two roles, like a festival:
- ``AuthServer`` is the box office. It checks who you are and hands you a signed
  wristband (a token).
- ``ResourceServer`` is a gate. It never phones the box office; it checks the
  wristband's signature against the box office's published public keys (a JWKS).

The migration runs in three phases, and both roles are told which one they are in:

1. ``CLASSICAL``: ES256 (ECDSA on P-256) compact JWTs. Where we started.
   A large quantum computer could forge these.
2. ``HYBRID``: every token carries two signatures over the same claims, ES256
   *and* ML-DSA, in a JWS General JSON Serialization. Gates require both, so a
   forger must break both ECDSA and ML-DSA. Two locks on one door.
3. ``PQ``: ML-DSA compact JWTs only. ECDSA is gone.

ML-DSA comes from RFC 9964 support in our joserfc fork. All ECDSA code lives in
``legacy.py``, which a phase-3 deployment deletes. Keys are generated at run
time and never written to disk.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from joserfc import jws, jwt
from joserfc.errors import BadSignatureError, JoseError
from joserfc.jwk import AKPKey, Key, KeySet

ISSUER = "https://auth.example.test"
AUDIENCE = "https://api.example.test"
TOKEN_LIFETIME = 300  # seconds

CLASSICAL_ALG = "ES256"
# ML-DSA-44 is NIST security category 2, the like-for-like match for ES256's
# 128-bit classical strength, and keeps a token under the 4 KB cookie limit.
DEFAULT_PQ_ALG = "ML-DSA-44"


class Phase(StrEnum):
    CLASSICAL = "classical"
    HYBRID = "hybrid"
    PQ = "pq"


class DowngradeError(JoseError):
    """A token is missing a signature that the current phase requires."""

    error = "downgrade"


def _required_algs(phase: Phase, pq_alg: str) -> set[str]:
    return {
        Phase.CLASSICAL: {CLASSICAL_ALG},
        Phase.HYBRID: {CLASSICAL_ALG, pq_alg},
        Phase.PQ: {pq_alg},
    }[phase]


@dataclass
class AuthServer:
    """Issues signed access tokens for the given migration phase."""

    phase: Phase = Phase.CLASSICAL
    pq_alg: str = DEFAULT_PQ_ALG
    issuer: str = ISSUER
    keys: dict[str, Key] = field(default_factory=dict)

    def __post_init__(self) -> None:
        algs = _required_algs(self.phase, self.pq_alg)
        if CLASSICAL_ALG in algs and CLASSICAL_ALG not in self.keys:
            from .legacy import generate_classical_key  # only phases 1 and 2 need ECDSA

            self.keys[CLASSICAL_ALG] = generate_classical_key()
        if self.pq_alg in algs and self.pq_alg not in self.keys:
            kid = self.pq_alg.lower().replace("-", "") + "-1"  # e.g. "mldsa44-1"
            self.keys[self.pq_alg] = AKPKey.generate_key(self.pq_alg, parameters={"kid": kid})  # type: ignore[arg-type]

    def jwks(self) -> dict[str, Any]:
        """The public keys gates use to check signatures (never the private parts)."""
        algs = _required_algs(self.phase, self.pq_alg)
        return dict(KeySet([self.keys[a] for a in sorted(algs)]).as_dict(private=False))

    def issue(self, subject: str, scope: str, now: int | None = None) -> str:
        now = int(time.time()) if now is None else now
        claims = {
            "iss": self.issuer,
            "aud": AUDIENCE,
            "sub": subject,
            "scope": scope,
            "iat": now,
            "exp": now + TOKEN_LIFETIME,
        }
        if self.phase is Phase.HYBRID:
            return self._issue_hybrid(claims)
        alg = CLASSICAL_ALG if self.phase is Phase.CLASSICAL else self.pq_alg
        key = self.keys[alg]
        return jwt.encode({"alg": alg, "kid": key.kid}, claims, key, algorithms=[alg])

    def _issue_hybrid(self, claims: dict[str, Any]) -> str:
        members = [
            {"protected": {"alg": alg, "kid": self.keys[alg].kid, "typ": "JWT"}} for alg in (CLASSICAL_ALG, self.pq_alg)
        ]
        keys = KeySet([self.keys[CLASSICAL_ALG], self.keys[self.pq_alg]])
        payload = json.dumps(claims, separators=(",", ":"))
        value = jws.serialize_json(members, payload, keys, algorithms=[CLASSICAL_ALG, self.pq_alg])  # type: ignore[arg-type]
        return json.dumps(value, separators=(",", ":"))


@dataclass
class ResourceServer:
    """Checks access tokens using the auth server's published JWKS."""

    jwks: dict[str, Any]
    phase: Phase = Phase.CLASSICAL
    pq_alg: str = DEFAULT_PQ_ALG
    issuer: str = ISSUER
    audience: str = AUDIENCE

    def verify(self, token: str, now: int | None = None) -> dict[str, Any]:
        """Return the token's claims, or raise a joserfc error if it isn't valid."""
        keys = KeySet.import_key_set(self.jwks)  # type: ignore[arg-type]
        required = _required_algs(self.phase, self.pq_alg)
        if self.phase is Phase.HYBRID:
            claims = self._verify_hybrid(token, keys, required)
        else:
            if token.lstrip().startswith("{"):
                raise DowngradeError("expected a compact JWT")
            claims = jwt.decode(token, keys, algorithms=sorted(required)).claims
        jwt.JWTClaimsRegistry(
            now=now,
            iss={"essential": True, "value": self.issuer},
            aud={"essential": True, "value": self.audience},
            sub={"essential": True},
            exp={"essential": True},
        ).validate(claims)
        return claims

    @staticmethod
    def _verify_hybrid(token: str, keys: KeySet, required: set[str]) -> dict[str, Any]:
        try:
            value = json.loads(token)
        except ValueError as error:
            raise DowngradeError("expected a hybrid (two-signature) token") from error
        if not isinstance(value, dict) or not isinstance(value.get("signatures"), list):
            raise DowngradeError("expected a hybrid (two-signature) token")
        obj = jws.deserialize_json(value, keys, algorithms=sorted(required))  # verifies every signature
        algs = [member.headers().get("alg") for member in obj.members]
        # Each required algorithm exactly once: stripping the ML-DSA signature
        # (or doubling up ES256) must not pass as "hybrid".
        if sorted(algs) != sorted(required):
            raise DowngradeError(f"hybrid tokens need exactly {sorted(required)}, got {algs}")
        try:
            claims = json.loads(obj.payload)
        except ValueError as error:  # pragma: no cover - signed by us, so always JSON
            raise BadSignatureError() from error
        if not isinstance(claims, dict):
            raise DowngradeError("payload is not a claims object")
        return claims
