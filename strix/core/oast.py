# Part of amberowl, © 2026 Jakob Kretz. Licensed under Apache-2.0.
"""Out-of-band (OAST) helper for blind vulnerabilities, built on interactsh.

``interactsh-client`` ships in the sandbox image, but run directly it blocks
the shell and prints interactions to a terminal no agent is watching. Every
scan gets ``OAST_HELPER_SANDBOX_PATH`` instead, which runs the client in the
background, hands out one tagged hostname per test, and reports which tags
were hit:

    python3 /workspace/.strix/oast/oast.py start
    python3 /workspace/.strix/oast/oast.py url ssrf-avatar     # -> ssrf-avatar.<id>.oast.fun
    python3 /workspace/.strix/oast/oast.py poll --tag ssrf-avatar

``STRIX_OAST_SERVER`` and ``STRIX_OAST_TOKEN`` on the host point the client at
a self-hosted interactsh server; the token is placed only in the sandbox.
"""

from __future__ import annotations

import json
import os
from typing import Any


OAST_DIR_SANDBOX_PATH = "/workspace/.strix/oast"
OAST_HELPER_SANDBOX_PATH = f"{OAST_DIR_SANDBOX_PATH}/oast.py"
OAST_CONFIG_SANDBOX_PATH = f"{OAST_DIR_SANDBOX_PATH}/config.json"

_OAST_HELPER = '''\
"""Out-of-band interaction helper around interactsh-client.

usage:
  python3 oast.py start               start the client in the background (idempotent)
  python3 oast.py url <tag>           hostname for one test: <tag>.<payload-domain>
  python3 oast.py poll [--tag TAG]    interactions so far (exit 0 if any, 1 if none)
  python3 oast.py status              whether the client runs, and its payload domain
  python3 oast.py stop                stop the client

Use a distinct tag per injection point (letters, digits, '-'), so a hit names
the request that caused it.
"""

import argparse
import json
import os
import re
import signal
import subprocess
import sys
import time

STATE = os.environ.get("STRIX_OAST_STATE_DIR", "{state_dir}")
CONFIG = os.path.join(STATE, "config.json")
PAYLOAD = os.path.join(STATE, "payload.txt")
INTERACTIONS = os.path.join(STATE, "interactions.jsonl")
SESSION = os.path.join(STATE, "session.yaml")
PID = os.path.join(STATE, "client.pid")
LOG = os.path.join(STATE, "client.log")
CLIENT = os.environ.get("STRIX_OAST_CLIENT", "interactsh-client")
TAG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{{0,39}}$")
START_TIMEOUT = float(os.environ.get("STRIX_OAST_START_TIMEOUT", "45"))


def _running():
    try:
        with open(PID, encoding="utf-8") as handle:
            pid = int(handle.read().strip())
        os.kill(pid, 0)
    except (OSError, ValueError):
        return None
    return pid


def _payload():
    try:
        with open(PAYLOAD, encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    return line.strip()
    except OSError:
        pass
    return None


def _config():
    try:
        with open(CONFIG, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {{}}


def start():
    os.makedirs(STATE, exist_ok=True)
    if _running() and _payload():
        print(_payload())
        return 0
    command = [
        CLIENT, "-json", "-o", INTERACTIONS, "-ps", "-psf", PAYLOAD,
        "-sf", SESSION, "-n", "1", "-poll-interval", "5",
    ]
    config = _config()
    if config.get("server"):
        command += ["-server", str(config["server"])]
    if config.get("token"):
        command += ["-token", str(config["token"])]
    if os.path.exists(PAYLOAD) and not os.path.exists(SESSION):
        os.remove(PAYLOAD)
    with open(LOG, "ab") as log:
        try:
            process = subprocess.Popen(
                command, stdout=log, stderr=log, stdin=subprocess.DEVNULL,
                start_new_session=True,
            )
        except OSError as error:
            print(f"ERROR: cannot run {{CLIENT}}: {{error}}")
            return 2
    with open(PID, "w", encoding="utf-8") as handle:
        handle.write(str(process.pid))
    deadline = time.monotonic() + START_TIMEOUT
    while time.monotonic() < deadline:
        if _payload():
            print(_payload())
            return 0
        if process.poll() is not None:
            break
        time.sleep(0.5)
    print(f"ERROR: interactsh-client gave no payload domain; see {{LOG}}")
    return 2


def url(tag):
    tag = tag.lower()
    if not TAG_RE.match(tag):
        print("ERROR: tag must be 1-40 lowercase letters, digits or '-', starting alphanumeric")
        return 2
    if not _payload() or not _running():
        code = start()
        if code:
            return code
    print(f"{{tag}}.{{_payload()}}")
    return 0


def _matches(entry, tag):
    full_id = str(entry.get("full-id") or "").lower()
    raw = str(entry.get("raw-request") or "").lower()
    if full_id == tag or full_id.startswith(tag + "."):
        return True
    # In the raw request the tag must start a hostname label, so tag "a" does not
    # match "data.example".
    return re.search(r"(?<![a-z0-9-])" + re.escape(tag) + "[.]", raw) is not None


def poll(tag=None):
    tag = tag.lower() if tag else None
    hits = []
    try:
        with open(INTERACTIONS, encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                if isinstance(entry, dict) and (tag is None or _matches(entry, tag)):
                    hits.append(entry)
    except OSError:
        pass
    if not _running():
        print("note: the client is not running; start it to keep receiving interactions")
    if not hits:
        print("no interactions" + (f" for tag {{tag}}" if tag else "") + " yet")
        return 1
    for entry in hits:
        request = " ".join(str(entry.get("raw-request") or "").split())[:300]
        print(
            f"{{entry.get('timestamp', '?')}} {{str(entry.get('protocol', '?')).upper()}}"
            f"{{' ' + entry['q-type'] if entry.get('q-type') else ''}} "
            f"from {{entry.get('remote-address', '?')}} id={{entry.get('full-id', '?')}}"
        )
        if request:
            print(f"  {{request}}")
    print(f"{{len(hits)}} interaction(s)")
    return 0


def status():
    pid = _running()
    running = f"yes (pid {{pid}})" if pid else "no"
    print(f"running: {{running}}; payload: {{_payload() or '-'}}")
    return 0 if pid else 1


def stop():
    pid = _running()
    if pid:
        try:
            os.killpg(pid, signal.SIGTERM)
        except OSError:
            os.kill(pid, signal.SIGTERM)
    try:
        os.remove(PID)
    except OSError:
        pass
    print("stopped" if pid else "not running")
    return 0


def main():
    parser = argparse.ArgumentParser(description="Out-of-band interactions via interactsh.")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("start")
    url_parser = sub.add_parser("url")
    url_parser.add_argument("tag")
    poll_parser = sub.add_parser("poll")
    poll_parser.add_argument("--tag")
    sub.add_parser("status")
    sub.add_parser("stop")
    args = parser.parse_args()
    if args.command == "start":
        return start()
    if args.command == "url":
        return url(args.tag)
    if args.command == "poll":
        return poll(args.tag)
    if args.command == "status":
        return status()
    return stop()


if __name__ == "__main__":
    sys.exit(main())
'''


def oast_helper_source(state_dir: str = OAST_DIR_SANDBOX_PATH) -> str:
    return _OAST_HELPER.format(state_dir=state_dir)


def oast_sandbox_files(environ: dict[str, str] | None = None) -> list[dict[str, Any]]:
    """``extra_files`` entries for the OAST helper, plus its server config if set."""
    env = os.environ if environ is None else environ
    files: list[dict[str, Any]] = [
        {
            "workspace_path": OAST_HELPER_SANDBOX_PATH,
            "content": oast_helper_source().encode("utf-8"),
        }
    ]
    server = env.get("STRIX_OAST_SERVER", "").strip()
    token = env.get("STRIX_OAST_TOKEN", "").strip()
    if server or token:
        config = {key: value for key, value in (("server", server), ("token", token)) if value}
        files.append(
            {
                "workspace_path": OAST_CONFIG_SANDBOX_PATH,
                "content": json.dumps(config).encode("utf-8"),
            }
        )
    return files
