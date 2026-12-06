"""Classical (ECDSA P-256) key handling, needed only in migration phases 1 and 2.

Keeping every classical piece in this one file is deliberate: a phase-3
(post-quantum only) deployment deletes it, and ``service.py`` never imports it
unless a phase needs ES256. The crypto inventory scan then shows ECDSA gone.
"""

from joserfc.jwk import ECKey


def generate_classical_key() -> ECKey:
    """An ES256 signing key; generated at run time, never stored."""
    return ECKey.generate_key("P-256", parameters={"kid": "es256-1"})
