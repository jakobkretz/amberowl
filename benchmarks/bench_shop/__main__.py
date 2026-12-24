# Part of amberowl, © 2026 Jakob Kretz. Licensed under Apache-2.0.
"""``python -m benchmarks.bench_shop [--host H] [--port P]``: serve the bench app.

It is insecure on purpose. The default 127.0.0.1 is reachable only from this
machine. Strix rewrites a ``localhost`` target to ``host.docker.internal`` for
its sandbox; if the sandbox cannot reach the app on Linux, bind to the docker
bridge IP (often 172.17.0.1) rather than 0.0.0.0 on a network you share.
"""

from __future__ import annotations

import argparse

from benchmarks.bench_shop.app import make_server


def main() -> None:
    parser = argparse.ArgumentParser(prog="python -m benchmarks.bench_shop")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8088)
    args = parser.parse_args()
    server = make_server(args.host, args.port)
    host, port = server.server_address[:2]
    if args.host not in {"127.0.0.1", "localhost", "::1"}:
        print(  # noqa: T201
            f"WARNING: bound to {args.host}; anyone who can reach it can exploit it."
        )
    print(f"bench_shop (deliberately vulnerable) on http://{host!s}:{port}")  # noqa: T201
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
