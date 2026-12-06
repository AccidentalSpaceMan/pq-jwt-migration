"""Measure what the migration costs: bytes and microseconds, per signature scheme.

Everything goes through joserfc, the way an application would use it, so the
numbers include JSON and base64url work, not just the raw signature maths.

Schemes:
- classical: ES256 (ECDSA P-256), Ed25519, RS256 (RSA-2048)
- post-quantum: ML-DSA-44, ML-DSA-65, ML-DSA-87
- hybrid: ES256 + ML-DSA-44 in one JWS General JSON token (what pqjwt's HYBRID phase issues)
"""

from __future__ import annotations

import json
import platform
import statistics
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import cryptography
from joserfc import jws, jwt
from joserfc.jwk import AKPKey, ECKey, Key, KeySet, OKPKey, RSAKey
from joserfc.util import urlsafe_b64decode

from .service import AUDIENCE, ISSUER, TOKEN_LIFETIME

SCHEMES = ["ES256", "Ed25519", "RS256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "Hybrid"]
FAMILY = {
    "ES256": "classical",
    "Ed25519": "classical",
    "RS256": "classical",
    "ML-DSA-44": "post-quantum",
    "ML-DSA-65": "post-quantum",
    "ML-DSA-87": "post-quantum",
    "Hybrid": "hybrid",
}
LABEL = {"Hybrid": "ES256 + ML-DSA-44", "RS256": "RS256 (RSA-2048)", "ES256": "ES256 (P-256)"}
OPERATIONS = ["keygen", "sign", "verify"]
COOKIE_LIMIT = 4096  # bytes a browser reliably stores in one cookie

CLAIMS: dict[str, Any] = {
    "iss": ISSUER,
    "aud": AUDIENCE,
    "sub": "alice",
    "scope": "read",
    "iat": 1_800_000_000,
    "exp": 1_800_000_000 + TOKEN_LIFETIME,
}


def _generate(scheme: str) -> Key:
    if scheme == "ES256":
        return ECKey.generate_key("P-256")
    if scheme == "Ed25519":
        return OKPKey.generate_key("Ed25519")
    if scheme == "RS256":
        return RSAKey.generate_key(2048)
    return AKPKey.generate_key(scheme)  # type: ignore[arg-type]


@dataclass
class Scheme:
    """Keys plus sign/verify functions for one scheme."""

    name: str
    keys: list[Key]
    algs: list[str]

    @classmethod
    def create(cls, name: str) -> Scheme:
        if name == "Hybrid":
            es = ECKey.generate_key("P-256", parameters={"kid": "ec"})
            pq = AKPKey.generate_key("ML-DSA-44", parameters={"kid": "pq"})
            return cls(name, [es, pq], ["ES256", "ML-DSA-44"])
        return cls(name, [_generate(name)], [name])

    @property
    def public_keys(self) -> KeySet:
        return KeySet.import_key_set(KeySet(self.keys).as_dict(private=False))

    def sign(self) -> str:
        if self.name == "Hybrid":
            members = [
                {"protected": {"alg": alg, "kid": key.kid}} for alg, key in zip(self.algs, self.keys, strict=True)
            ]
            value = jws.serialize_json(members, json.dumps(CLAIMS), KeySet(self.keys), algorithms=self.algs)  # type: ignore[arg-type]
            return json.dumps(value, separators=(",", ":"))
        return jwt.encode({"alg": self.algs[0]}, CLAIMS, self.keys[0], algorithms=self.algs)

    def verifier(self) -> Callable[[str], object]:
        public = self.public_keys
        if self.name == "Hybrid":
            return lambda token: jws.deserialize_json(json.loads(token), public, algorithms=self.algs)
        key = public.keys[0]
        return lambda token: jwt.decode(token, key, algorithms=self.algs)


def measure_sizes(scheme: Scheme) -> dict[str, int]:
    """Bytes: raw public key(s), published JWK(s), raw signature(s), and the whole token."""
    token = scheme.sign()
    if scheme.name == "Hybrid":
        sigs = [urlsafe_b64decode(s["signature"].encode()) for s in json.loads(token)["signatures"]]
    else:
        sigs = [urlsafe_b64decode(token.split(".")[2].encode())]
    pub_raw = 0
    for key in scheme.keys:
        native: Any = key.public_key
        if hasattr(native, "public_bytes_raw"):
            pub_raw += len(native.public_bytes_raw())
        elif isinstance(key, ECKey):
            pub_raw += 2 * 32  # P-256 point: x and y
        else:
            pub_raw += native.key_size // 8  # RSA modulus
    jwks = json.dumps(dict(KeySet(scheme.keys).as_dict(private=False)), separators=(",", ":"))
    return {
        "public_key": pub_raw,
        "jwks": len(jwks),
        "signature": sum(len(s) for s in sigs),
        "token": len(token),
    }


def time_op(fn: Callable[[], object], iterations: int, repeats: int) -> float:
    """Median microseconds per call over ``repeats`` loops of ``iterations`` calls."""
    fn()  # warm up
    per_call = []
    for _ in range(repeats):
        start = time.perf_counter_ns()
        for _ in range(iterations):
            fn()
        per_call.append((time.perf_counter_ns() - start) / iterations / 1000)
    return statistics.median(per_call)


def cpu_name() -> str:
    try:
        if sys.platform == "win32":
            import winreg

            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"HARDWARE\DESCRIPTION\System\CentralProcessor\0")
            return str(winreg.QueryValueEx(key, "ProcessorNameString")[0]).strip()
        if sys.platform == "darwin":
            out = subprocess.run(["sysctl", "-n", "machdep.cpu.brand_string"], capture_output=True, text=True)
            if out.stdout.strip():
                return out.stdout.strip()
        if Path("/proc/cpuinfo").exists():
            for line in Path("/proc/cpuinfo").read_text().splitlines():
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except Exception:
        pass
    return platform.processor() or platform.machine() or "unknown"


def environment() -> dict[str, str]:
    import joserfc
    from cryptography.hazmat.backends.openssl import backend

    return {
        "cpu": cpu_name(),
        "os": f"{platform.system()} {platform.release()}",
        "python": platform.python_version(),
        "joserfc": joserfc.__version__ + " (AccidentalSpaceMan fork, RFC 9964)",
        "cryptography": cryptography.__version__,
        "openssl (cryptography)": backend.openssl_version_text(),
    }


@dataclass
class BenchResult:
    sizes: dict[str, dict[str, int]]
    microseconds: dict[str, dict[str, float]]  # scheme -> operation -> median us per call
    iterations: int
    repeats: int
    environment: dict[str, str] = field(default_factory=dict)

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2) + "\n"

    @classmethod
    def from_json(cls, text: str) -> BenchResult:
        return cls(**json.loads(text))


def run(iterations: int = 300, repeats: int = 5, keygen_iterations: int = 100) -> BenchResult:
    sizes: dict[str, dict[str, int]] = {}
    timings: dict[str, dict[str, float]] = {}
    for name in SCHEMES:
        scheme = Scheme.create(name)
        token = scheme.sign()
        verify = scheme.verifier()
        sizes[name] = measure_sizes(scheme)
        timings[name] = {
            "keygen": round(time_op(lambda n=name: Scheme.create(n), keygen_iterations, repeats), 1),
            "sign": round(time_op(scheme.sign, iterations, repeats), 1),
            "verify": round(time_op(lambda v=verify, t=token: v(t), iterations, repeats), 1),
        }
    return BenchResult(sizes, timings, iterations, repeats, environment())


def format_table(result: BenchResult) -> str:
    head = f"{'scheme':<20}{'pub key':>9}{'JWKS':>7}{'sig':>7}{'token':>7}{'keygen':>10}{'sign':>9}{'verify':>9}"
    lines = [head, f"{'':<20}{'bytes':>9}{'bytes':>7}{'bytes':>7}{'bytes':>7}{'us':>10}{'us':>9}{'us':>9}"]
    for name in SCHEMES:
        s, t = result.sizes[name], result.microseconds[name]
        flag = "  > cookie limit" if s["token"] > COOKIE_LIMIT else ""
        lines.append(
            f"{LABEL.get(name, name):<20}{s['public_key']:>9}{s['jwks']:>7}{s['signature']:>7}{s['token']:>7}"
            f"{t['keygen']:>10.1f}{t['sign']:>9.1f}{t['verify']:>9.1f}{flag}"
        )
    return "\n".join(lines)
