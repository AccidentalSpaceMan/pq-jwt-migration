"""Command line: ``python -m pqjwt demo`` and ``python -m pqjwt bench``."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .service import AuthServer, DowngradeError, Phase, ResourceServer


def demo() -> int:
    """Walk through the three migration phases, then try two attacks."""
    print("pq-jwt-migration: one token service, three phases\n")
    for phase in Phase:
        auth = AuthServer(phase=phase)
        gate = ResourceServer(jwks=auth.jwks(), phase=phase)
        token = auth.issue("alice", "read")
        claims = gate.verify(token)
        algs = ", ".join(k.get("alg") or f"{k['kty']} {k.get('crv', '')}".strip() for k in auth.jwks()["keys"])
        print(
            f"  phase {phase.value:<9}  keys: {algs:<22} token: {len(token):>5} bytes  ->  verified sub={claims['sub']}"
        )

    print("\nAttacks a migration invites:")
    hybrid = AuthServer(phase=Phase.HYBRID)
    gate = ResourceServer(jwks=hybrid.jwks(), phase=Phase.HYBRID)
    value = json.loads(hybrid.issue("alice", "read"))
    value["signatures"] = value["signatures"][:1]  # keep only ES256
    try:
        gate.verify(json.dumps(value))
        print("  strip the ML-DSA signature        -> ACCEPTED (bad!)")
        return 1
    except DowngradeError:
        print("  strip the ML-DSA signature        -> rejected (downgrade)")

    classical = AuthServer(phase=Phase.CLASSICAL)
    pq = AuthServer(phase=Phase.PQ)
    pq_gate = ResourceServer(jwks={"keys": pq.jwks()["keys"] + classical.jwks()["keys"]}, phase=Phase.PQ)
    try:
        pq_gate.verify(classical.issue("alice", "admin"))
        print("  ES256 token at a post-quantum gate -> ACCEPTED (bad!)")
        return 1
    except Exception as error:  # joserfc raises UnsupportedAlgorithmError here
        print(f"  ES256 token at a post-quantum gate -> rejected ({type(error).__name__})")
    return 0


def bench(args: argparse.Namespace) -> int:
    from . import bench as b
    from .chart import render

    if args.quick:
        result = b.run(iterations=30, repeats=3, keygen_iterations=3)
    else:
        result = b.run(iterations=args.iterations, repeats=args.repeats)
    print(b.format_table(result))
    print(
        f"\n{result.environment.get('cpu')} · Python {result.environment.get('python')} · "
        f"median of {result.repeats} runs"
    )
    if args.json:
        Path(args.json).write_text(result.to_json(), encoding="utf-8")
        print(f"wrote {args.json}")
    if args.svg:
        Path(args.svg).write_text(render(result), encoding="utf-8")
        print(f"wrote {args.svg}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m pqjwt", description=__doc__)
    parser.add_argument("--version", action="version", version=f"pq-jwt-migration {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("demo", help="walk through the three migration phases and two attacks")
    p = sub.add_parser("bench", help="measure token sizes and sign/verify speed")
    p.add_argument("--quick", action="store_true", help="a fast, rougher run")
    p.add_argument("--iterations", type=int, default=300)
    p.add_argument("--repeats", type=int, default=5)
    p.add_argument("--json", default="docs/bench-results.json", help="write results here ('' to skip)")
    p.add_argument("--svg", default="docs/bench-chart.svg", help="write the chart here ('' to skip)")
    args = parser.parse_args(argv)
    if args.command == "demo":
        return demo()
    return bench(args)


if __name__ == "__main__":
    sys.exit(main())
