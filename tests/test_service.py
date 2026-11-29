"""Behaviour the migration must keep: good tokens pass, bad ones fail."""

import pytest
from joserfc.errors import BadSignatureError, ExpiredTokenError, InvalidClaimError, JoseError

from pqjwt.service import TOKEN_LIFETIME, AuthServer, ResourceServer


@pytest.fixture
def servers():
    auth = AuthServer()
    return auth, ResourceServer(jwks=auth.jwks())


def test_valid_token_is_accepted(servers):
    auth, api = servers
    claims = api.verify(auth.issue("alice", "read"))
    assert claims["sub"] == "alice"
    assert claims["scope"] == "read"


def test_jwks_has_no_private_key(servers):
    auth, _ = servers
    (key,) = auth.jwks()["keys"]
    assert "d" not in key


def test_tampered_payload_is_rejected(servers):
    auth, api = servers
    header, _payload, sig = auth.issue("alice", "read").split(".")
    forged_payload = AuthServer().issue("alice", "admin").split(".")[1]
    with pytest.raises(BadSignatureError):
        api.verify(f"{header}.{forged_payload}.{sig}")


def test_token_from_another_issuer_key_is_rejected(servers):
    _, api = servers
    impostor = AuthServer()  # same kid, different key
    with pytest.raises(BadSignatureError):
        api.verify(impostor.issue("mallory", "admin"))


def test_expired_token_is_rejected(servers):
    auth, api = servers
    token = auth.issue("alice", "read", now=1_000_000)
    with pytest.raises(ExpiredTokenError):
        api.verify(token, now=1_000_000 + TOKEN_LIFETIME + 1)


def test_wrong_audience_is_rejected(servers):
    auth, _ = servers
    api = ResourceServer(jwks=auth.jwks(), audience="https://other.example.test")
    with pytest.raises(InvalidClaimError):
        api.verify(auth.issue("alice", "read"))


def test_alg_none_is_rejected(servers):
    auth, api = servers
    _header, payload, _ = auth.issue("alice", "read").split(".")
    none_header = "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0"  # {"alg":"none","typ":"JWT"}
    with pytest.raises(JoseError):
        api.verify(f"{none_header}.{payload}.")
