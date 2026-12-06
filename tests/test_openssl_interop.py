"""A second opinion: OpenSSL checks joserfc's ML-DSA signatures, and the other way round.

joserfc signs through Python's ``cryptography`` package. If both ends of a test
use the same library, a shared bug would go unnoticed, so here the OpenSSL
command-line tool (3.5 or newer) acts as an independent witness. The tests are
skipped where no ML-DSA-capable ``openssl`` is on PATH (e.g. macOS LibreSSL).
"""

import shutil
import subprocess

import pytest
from joserfc import jws
from joserfc.jwk import AKPKey
from joserfc.util import urlsafe_b64decode, urlsafe_b64encode

ALGORITHMS = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]
OPENSSL = shutil.which("openssl")


def _openssl_has_mldsa() -> bool:
    if not OPENSSL:
        return False
    result = subprocess.run([OPENSSL, "list", "-signature-algorithms"], capture_output=True, text=True, check=False)
    return result.returncode == 0 and "ML-DSA-65" in result.stdout


pytestmark = pytest.mark.skipif(not _openssl_has_mldsa(), reason="needs an openssl with ML-DSA (3.5+)")


def openssl(*args: str) -> subprocess.CompletedProcess[str]:
    assert OPENSSL is not None
    return subprocess.run([OPENSSL, *args], capture_output=True, text=True, check=False)


@pytest.mark.parametrize("alg", ALGORITHMS)
def test_openssl_verifies_joserfc_signature(alg, tmp_path):
    key = AKPKey.generate_key(alg)  # type: ignore[arg-type]
    value = jws.serialize_compact({"alg": alg}, b"signed by joserfc", key, algorithms=[alg])
    header, payload, signature = value.split(".")
    (tmp_path / "tbs").write_bytes(f"{header}.{payload}".encode())
    (tmp_path / "sig").write_bytes(urlsafe_b64decode(signature.encode()))
    (tmp_path / "pub.pem").write_bytes(key.as_pem())

    ok = openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(tmp_path / "pub.pem"),
                 "-in", str(tmp_path / "tbs"), "-sigfile", str(tmp_path / "sig"))  # fmt: skip
    assert ok.returncode == 0, ok.stdout + ok.stderr
    assert "Verified Successfully" in ok.stdout

    (tmp_path / "tbs").write_bytes(f"{header}.{payload}x".encode())
    bad = openssl("pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", str(tmp_path / "pub.pem"),
                  "-in", str(tmp_path / "tbs"), "-sigfile", str(tmp_path / "sig"))  # fmt: skip
    assert bad.returncode != 0


@pytest.mark.parametrize("alg", ALGORITHMS)
def test_joserfc_verifies_openssl_signature(alg, tmp_path):
    assert openssl("genpkey", "-algorithm", alg, "-out", str(tmp_path / "key.pem")).returncode == 0
    exported = openssl("pkey", "-in", str(tmp_path / "key.pem"), "-pubout", "-out", str(tmp_path / "pub.pem"))
    assert exported.returncode == 0

    header = urlsafe_b64encode(f'{{"alg":"{alg}"}}'.encode()).decode()
    payload = urlsafe_b64encode(b"signed by openssl").decode()
    (tmp_path / "tbs").write_bytes(f"{header}.{payload}".encode())
    signed = openssl("pkeyutl", "-sign", "-rawin", "-inkey", str(tmp_path / "key.pem"),
                     "-in", str(tmp_path / "tbs"), "-out", str(tmp_path / "sig"))  # fmt: skip
    assert signed.returncode == 0, signed.stderr
    signature = urlsafe_b64encode((tmp_path / "sig").read_bytes()).decode()

    public_key = AKPKey.import_key((tmp_path / "pub.pem").read_bytes())
    assert public_key.alg == alg
    obj = jws.deserialize_compact(f"{header}.{payload}.{signature}", public_key, algorithms=[alg])
    assert obj.payload == b"signed by openssl"


def test_same_seed_same_public_key(tmp_path):
    """OpenSSL and joserfc grow the same public key from the same 32-byte seed."""
    seed = bytes(range(32))
    for alg in ALGORITHMS:
        out = tmp_path / f"{alg}.pem"
        made = openssl("genpkey", "-algorithm", alg, "-pkeyopt", f"hexseed:{seed.hex()}", "-out", str(out))
        assert made.returncode == 0, made.stderr
        pub = openssl("pkey", "-in", str(out), "-pubout")
        from_openssl = AKPKey.import_key(pub.stdout.encode())
        from_seed = AKPKey.import_key({"kty": "AKP", "alg": alg, "pub": from_openssl["pub"],
                                       "priv": urlsafe_b64encode(seed).decode()})  # fmt: skip
        assert from_seed.as_dict() == from_openssl.as_dict()
