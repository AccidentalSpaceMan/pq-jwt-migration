"""Behaviour every migration phase must keep, plus the attacks a migration invites."""

import json

import pytest
from joserfc.errors import BadSignatureError, ExpiredTokenError, InvalidClaimError, JoseError
from joserfc.util import urlsafe_b64decode, urlsafe_b64encode

from pqjwt.service import TOKEN_LIFETIME, AuthServer, DowngradeError, Phase, ResourceServer

PHASES = list(Phase)


def make(phase, **kwargs):
    auth = AuthServer(phase=phase, **kwargs)
    return auth, ResourceServer(jwks=auth.jwks(), phase=phase, **kwargs)


@pytest.mark.parametrize("phase", PHASES)
def test_valid_token_is_accepted(phase):
    auth, api = make(phase)
    claims = api.verify(auth.issue("alice", "read"))
    assert claims["sub"] == "alice"
    assert claims["scope"] == "read"


@pytest.mark.parametrize("phase", PHASES)
def test_jwks_has_no_private_key(phase):
    auth, _ = make(phase)
    for key in auth.jwks()["keys"]:
        assert "d" not in key
        assert "priv" not in key


def test_jwks_keys_per_phase():
    def ktys(phase):
        return sorted(k["kty"] for k in AuthServer(phase=phase).jwks()["keys"])

    assert ktys(Phase.CLASSICAL) == ["EC"]
    assert ktys(Phase.HYBRID) == ["AKP", "EC"]
    assert ktys(Phase.PQ) == ["AKP"]


@pytest.mark.parametrize("phase", PHASES)
def test_unknown_key_in_jwks_does_not_lock_users_out(phase):
    """An issuer may publish a newer algorithm before this gate understands it."""
    auth = AuthServer(phase=phase)
    future = {"kty": "AKP", "alg": "FUTURE-1", "kid": "future", "pub": "AAAA"}
    api = ResourceServer(jwks={"keys": [future, *auth.jwks()["keys"]]}, phase=phase)
    assert api.verify(auth.issue("alice", "read"))["sub"] == "alice"


@pytest.mark.parametrize("phase", PHASES)
def test_impostor_key_is_rejected(phase):
    _, api = make(phase)
    impostor = AuthServer(phase=phase)  # same kids, different keys
    with pytest.raises(BadSignatureError):
        api.verify(impostor.issue("mallory", "admin"))


@pytest.mark.parametrize("phase", PHASES)
def test_expired_token_is_rejected(phase):
    auth, api = make(phase)
    token = auth.issue("alice", "read", now=1_000_000)
    with pytest.raises(ExpiredTokenError):
        api.verify(token, now=1_000_000 + TOKEN_LIFETIME + 1)


@pytest.mark.parametrize("phase", PHASES)
def test_wrong_audience_is_rejected(phase):
    auth, _ = make(phase)
    api = ResourceServer(jwks=auth.jwks(), phase=phase, audience="https://other.example.test")
    with pytest.raises(InvalidClaimError):
        api.verify(auth.issue("alice", "read"))


# --- compact phases (CLASSICAL, PQ) -------------------------------------------


@pytest.mark.parametrize("phase", [Phase.CLASSICAL, Phase.PQ])
def test_tampered_payload_is_rejected(phase):
    auth, api = make(phase)
    header, _payload, sig = auth.issue("alice", "read").split(".")
    forged_payload = AuthServer(phase=phase).issue("alice", "admin").split(".")[1]
    with pytest.raises(BadSignatureError):
        api.verify(f"{header}.{forged_payload}.{sig}")


@pytest.mark.parametrize("phase", [Phase.CLASSICAL, Phase.PQ])
def test_alg_none_is_rejected(phase):
    auth, api = make(phase)
    _header, payload, _ = auth.issue("alice", "read").split(".")
    none_header = urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode()
    with pytest.raises(JoseError):
        api.verify(f"{none_header}.{payload}.")


def test_pq_gate_rejects_classical_token():
    """Downgrade: once a gate is post-quantum, an ECDSA token must not get in."""
    classical, _ = make(Phase.CLASSICAL)
    pq_auth, _ = make(Phase.PQ)
    # even if the gate still had the old EC key in its JWKS
    jwks = {"keys": pq_auth.jwks()["keys"] + classical.jwks()["keys"]}
    gate = ResourceServer(jwks=jwks, phase=Phase.PQ)
    with pytest.raises(JoseError):
        gate.verify(classical.issue("alice", "read"))


@pytest.mark.parametrize("phase", [Phase.CLASSICAL, Phase.PQ])
def test_compact_gate_rejects_hybrid_shape(phase):
    hybrid, _ = make(Phase.HYBRID)
    _, gate = make(phase)
    with pytest.raises(DowngradeError):
        gate.verify(hybrid.issue("alice", "read"))


# --- hybrid phase ---------------------------------------------------------------


def hybrid_parts():
    auth, api = make(Phase.HYBRID)
    value = json.loads(auth.issue("alice", "read"))
    return auth, api, value


def test_hybrid_token_has_both_signatures():
    _, _, value = hybrid_parts()
    algs = sorted(json.loads(_b64json(s["protected"]))["alg"] for s in value["signatures"])
    assert algs == ["ES256", "ML-DSA-44"]


def _b64json(segment):
    return urlsafe_b64decode(segment.encode())


def test_hybrid_stripping_pq_signature_is_rejected():
    """The classic hybrid attack: drop the post-quantum signature and hope nobody checks."""
    _, api, value = hybrid_parts()
    value["signatures"] = [s for s in value["signatures"] if b"ES256" in _b64json(s["protected"])]
    with pytest.raises(DowngradeError):
        api.verify(json.dumps(value))


def test_hybrid_stripping_classical_signature_is_rejected():
    _, api, value = hybrid_parts()
    value["signatures"] = [s for s in value["signatures"] if b"ML-DSA" in _b64json(s["protected"])]
    with pytest.raises(DowngradeError):
        api.verify(json.dumps(value))


def test_hybrid_duplicate_classical_signature_is_rejected():
    _, api, value = hybrid_parts()
    es = next(s for s in value["signatures"] if b"ES256" in _b64json(s["protected"]))
    value["signatures"] = [es, es]
    with pytest.raises(DowngradeError):
        api.verify(json.dumps(value))


@pytest.mark.parametrize("which", ["ES256", "ML-DSA"])
def test_hybrid_one_bad_signature_fails_the_token(which):
    """Two locks: breaking either one is enough to keep the door shut."""
    _, api, value = hybrid_parts()
    other = json.loads(AuthServer(phase=Phase.HYBRID).issue("alice", "read"))
    for i, sig in enumerate(value["signatures"]):
        if which.encode() in _b64json(sig["protected"]):
            value["signatures"][i]["signature"] = other["signatures"][i]["signature"]
    with pytest.raises(BadSignatureError):
        api.verify(json.dumps(value))


def test_hybrid_tampered_payload_is_rejected():
    _, api, value = hybrid_parts()
    claims = json.loads(_b64json(value["payload"]))
    claims["scope"] = "admin"
    value["payload"] = urlsafe_b64encode(json.dumps(claims).encode()).decode()
    with pytest.raises(BadSignatureError):
        api.verify(json.dumps(value))


@pytest.mark.parametrize("phase", [Phase.CLASSICAL, Phase.PQ])
def test_hybrid_gate_rejects_single_signature_tokens(phase):
    single, _ = make(phase)
    hybrid_auth, _ = make(Phase.HYBRID)
    gate = ResourceServer(jwks=hybrid_auth.jwks(), phase=Phase.HYBRID)
    with pytest.raises(DowngradeError):
        gate.verify(single.issue("alice", "read"))


@pytest.mark.parametrize("junk", ["[]", '{"payload":"e30"}', "not json"])
def test_hybrid_gate_rejects_junk(junk):
    _, api, _ = hybrid_parts()
    with pytest.raises(DowngradeError):
        api.verify(junk)


# --- sizes ----------------------------------------------------------------------


def test_token_sizes_against_cookie_limit():
    """A browser cookie holds about 4096 bytes: ML-DSA-44 fits, ML-DSA-65 does not."""
    es = len(AuthServer(phase=Phase.CLASSICAL).issue("alice", "read"))
    pq44 = len(AuthServer(phase=Phase.PQ).issue("alice", "read"))
    pq65 = len(AuthServer(phase=Phase.PQ, pq_alg="ML-DSA-65").issue("alice", "read"))
    assert es < 400
    assert 3227 < pq44 < 4096
    assert pq65 > 4096


@pytest.mark.parametrize("pq_alg", ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"])
def test_all_parameter_sets_work(pq_alg):
    for phase in (Phase.HYBRID, Phase.PQ):
        auth, api = make(phase, pq_alg=pq_alg)
        assert api.verify(auth.issue("alice", "read"))["sub"] == "alice"


def test_pq_phase_runs_without_legacy_module(monkeypatch):
    """Phase 3 deletes legacy.py: the PQ service must not need it."""
    import sys

    monkeypatch.setitem(sys.modules, "pqjwt.legacy", None)  # any import of it now fails
    auth, api = make(Phase.PQ)
    assert api.verify(auth.issue("alice", "read"))["sub"] == "alice"
    with pytest.raises(ImportError):
        AuthServer(phase=Phase.HYBRID)
