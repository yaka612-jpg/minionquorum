"""CLI entry point for MinionQuorum (doctor | quorum-audit | probes | serve)."""
from __future__ import annotations

import argparse
import json
import logging
import sys

import openminion

from . import __version__
from .agent import run_quorum_audit
from .sdk_probes import run_all_sdk_probes
from .web import serve_forever


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="minion-quorum",
        description="MinionQuorum — Cortensor PoI Quorum Verifier & OpenMinion 0.1.26 Policy-Gated Auditor",
    )
    parser.add_argument("--verbose", action="store_true", help="Show OpenMinion INFO bootstrap logs")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("doctor", help="Inspect installed OpenMinion 0.1.26 SDK and Python runtime")

    p_audit = sub.add_parser("quorum-audit", help="Run OpenMinion Agent audit with 3-miner Cortensor PoI quorum")
    p_audit.add_argument("target", nargs="?", default="fixtures/sample_cortensor_app")
    p_audit.add_argument("--mode", choices=["healthy_3", "byzantine_1", "split_fail"], default="byzantine_1")
    p_audit.add_argument("--approve-writes", action="store_true", help="Approve WRITE_SAFE attestation if PoI quorum passes")
    p_audit.add_argument("--no-resume", action="store_true", help="Skip multi-turn resume=True verification")

    p_probes = sub.add_parser("probes", help="Run 6 empirical OpenMinion 0.1.26 building-block probes")
    p_probes.add_argument("target", nargs="?", default="fixtures/sample_cortensor_app")

    p_serve = sub.add_parser("serve", help="Launch MinionQuorum interactive Web Mission Console")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8799)

    args = parser.parse_args(argv)
    if not args.verbose:
        for name in ("openminion", "httpx", "httpcore", "alembic"):
            logging.getLogger(name).setLevel(logging.ERROR)

    if args.cmd == "doctor":
        print(json.dumps({
            "minionquorum_version": __version__,
            "openminion_version": openminion.__version__,
            "python_version": sys.version.split()[0],
            "public_exports": openminion.__all__,
        }, indent=2))
        return 0

    if args.cmd == "quorum-audit":
        res = run_quorum_audit(
            args.target,
            mode=args.mode,
            approve_writes=args.approve_writes,
            request_write=True,
            test_resume=not args.no_resume,
        )
        print(json.dumps(res, indent=2))
        return 0

    if args.cmd == "probes":
        res = run_all_sdk_probes(args.target)
        print(json.dumps(res, indent=2))
        return 0

    if args.cmd == "serve":
        serve_forever(host=args.host, port=args.port)
        return 0

    return 1
