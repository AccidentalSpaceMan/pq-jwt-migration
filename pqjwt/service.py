"""A tiny token service: the thing we migrate.

Two roles, like a festival:
- ``AuthServer`` is the box office. It checks who you are and hands you a signed
  wristband (a JWT).
- ``ResourceServer`` is a gate. It never phones the box office; it checks the
  wristband's signature against the box office's published public keys (a JWKS).

This is the BEFORE state: tokens are signed with ES256 (ECDSA on P-256), which a
large quantum computer could forge. Keys are generated at run time and never
written to disk.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from joserfc import jwt
from joserfc.jwk import ECKey, KeySet

ISSUER = "https://auth.example.test"
AUDIENCE = "https://api.example.test"
ALGORITHM = "ES256"
TOKEN_LIFETIME = 300  # seconds


@dataclass
class AuthServer:
    """Issues signed access tokens."""

    issuer: str = ISSUER
    key: ECKey = field(default_factory=lambda: ECKey.generate_key("P-256", parameters={"kid": "es256-1"}))

    def jwks(self) -> dict[str, Any]:
        """The public keys gates use to check signatures (never the private part)."""
        return dict(KeySet([self.key]).as_dict(private=False))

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
        header = {"alg": ALGORITHM, "kid": self.key.kid}
        return jwt.encode(header, claims, self.key, algorithms=[ALGORITHM])


@dataclass
class ResourceServer:
    """Checks access tokens using the auth server's published JWKS."""

    jwks: dict[str, Any]
    issuer: str = ISSUER
    audience: str = AUDIENCE

    def verify(self, token: str, now: int | None = None) -> dict[str, Any]:
        """Return the token's claims, or raise a joserfc error if it isn't valid."""
        keys = KeySet.import_key_set(self.jwks)  # type: ignore[arg-type]
        decoded = jwt.decode(token, keys, algorithms=[ALGORITHM])
        registry = jwt.JWTClaimsRegistry(
            now=now,
            iss={"essential": True, "value": self.issuer},
            aud={"essential": True, "value": self.audience},
            sub={"essential": True},
            exp={"essential": True},
        )
        registry.validate(decoded.claims)
        return decoded.claims
