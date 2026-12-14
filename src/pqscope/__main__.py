"""CLI for pqscope."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import render_text, scan_path, scan_text


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="pqscope", description="Post-quantum crypto migration radar")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("path")
    s.add_argument("--format", choices=("text", "json"), default="text")
    s.add_argument("--fail-on", choices=("critical", "high", "medium", "low", "none"), default="none")
    d = sub.add_parser("demo")
    d.add_argument("--dir", required=True)
    d.add_argument("--format", choices=("text", "json"), default="text")
    args = p.parse_args(argv)

    if args.cmd == "demo":
        os.makedirs(args.dir, exist_ok=True)
        sample = (
            "from cryptography.hazmat.primitives.asymmetric import rsa\n"
            "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
            "# root signing key stored long-term for TLS server\n"
            "sig = private_key.sign(data, ec.ECDSA(hashes.SHA256()))\n"
            "cert = load_pem_private_key(open('ca-private-key.pem','rb').read())\n"
        )
        with open(os.path.join(args.dir, "tls.py"), "w", encoding="utf-8") as fh:
            fh.write(sample)
        args.path = args.dir

    report = scan_path(args.path)
    if args.format == "json":
        print(json.dumps(report.as_dict(), ensure_ascii=False, indent=2))
    else:
        print(render_text(report))

    if args.cmd == "scan" and args.fail_on != "none":
        order = ("critical", "high", "medium", "low")
        threshold = order.index(args.fail_on)
        if any(order.index(f.priority) <= threshold for f in report.findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
