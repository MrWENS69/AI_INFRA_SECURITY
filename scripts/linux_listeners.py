"""Listen on the TCP addresses given, for a test, and do nothing else.

    python3 scripts/linux_listeners.py 100.64.0.7:5432 0.0.0.0:9200 [--seconds 600]

Used by the Linux jobs of the CI on a throwaway machine (#592): ports that `aisec recon host` holds as sensitive,
each bound where the test wants it. Nothing is ever read from a connection or answered to one.
"""
from __future__ import annotations

import argparse
import socket
import sys
import time


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("where", nargs="+", metavar="ADDRESS:PORT")
    ap.add_argument("--seconds", type=int, default=600)
    args = ap.parse_args(argv)
    sockets = []
    for where in args.where:
        address, _, port = where.rpartition(":")
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((address, int(port)))
        sock.listen(1)
        sockets.append(sock)
        print(f"listening on {address}:{port}", flush=True)
    time.sleep(args.seconds)
    return 0


if __name__ == "__main__":
    sys.exit(main())
