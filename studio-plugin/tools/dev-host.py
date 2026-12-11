#!/usr/bin/env python3
"""A stand-in Arbiter host for trying the Studio plugin by hand.

The desktop workbench that normally drives the plugin is not part of this
repository. This script speaks the same loopback protocol (see ../PROTOCOL.md)
so the plugin can be checked in real Studio. It uses only the standard library,
listens on 127.0.0.1:49122 and nowhere else, and queues the commands given on
the command line:

    arbiter patch my-game --json > patches.json
    arbiter redteam my-game --harness-out redteam.luau --explorer-out explorer.luau
    python3 studio-plugin/tools/dev-host.py \\
        --patches patches.json --harness redteam=redteam.luau --out-dir host-out

Paste the printed token into the plugin and press Pair. Every ack, trace and
harness result is printed and saved under --out-dir. Type `requeue` and press
Enter to send the same commands again (for the stale-patch check), or `quit`.
"""

import argparse
import json
import secrets
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HOST, PORT = "127.0.0.1", 49122
HARNESS_ACTIONS = {
    "redteam": "run_redteam_harness",
    "explorer": "run_explorer_harness",
    "collusion": "run_collusion_harness",
}
POST_PATHS = {
    "/api/studio/ack": "ack",
    "/api/studio/trace": "trace",
    "/api/studio/redteam-result": "redteam-result",
}
MAX_BODY = 16 * 1024 * 1024


def build_commands(args):
    commands = []
    for path in args.patches or []:
        entries = json.loads(Path(path).read_text(encoding="utf-8"))
        for entry in entries:
            cmd = {
                "action": "apply_patch",
                # Older `arbiter patch --json` output has no studio_path.
                "roblox_path": entry.get("studio_path") or entry["roblox_path"],
                "patched_source": entry["patched_source"],
            }
            if not args.unverified:
                cmd["original_source"] = entry["original_source"]
            commands.append(cmd)
    for spec in args.harness or []:
        kind, _, path = spec.partition("=")
        if kind not in HARNESS_ACTIONS or not path:
            sys.exit(f"--harness takes redteam=FILE, explorer=FILE or collusion=FILE, not {spec!r}")
        commands.append(
            {"action": HARNESS_ACTIONS[kind], "harness_luau": Path(path).read_text(encoding="utf-8")}
        )
    for path in args.command or []:
        commands.append(json.loads(Path(path).read_text(encoding="utf-8")))
    return commands


class State:
    def __init__(self, token, commands, out_dir):
        self.token = token
        self.template = commands
        self.queue = []
        self.next_id = 1
        self.out_dir = out_dir
        self.saved = 0
        self.lock = threading.Lock()
        self.requeue()

    def requeue(self):
        with self.lock:
            for cmd in self.template:
                self.queue.append(dict(cmd, id=self.next_id))
                self.next_id += 1
            return len(self.template)

    def pop(self):
        with self.lock:
            return self.queue.pop(0) if self.queue else None

    def save(self, kind, body):
        with self.lock:
            self.saved += 1
            n = self.saved
        if self.out_dir:
            self.out_dir.mkdir(parents=True, exist_ok=True)
            (self.out_dir / f"{n:03d}-{kind}.json").write_bytes(body)


def describe(cmd):
    if cmd["action"] == "apply_patch":
        mode = "verified" if "original_source" in cmd else "unverified"
        return f"apply_patch {cmd.get('roblox_path')} ({mode})"
    return cmd.get("action", "?")


def make_handler(state):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def authorized(self):
            if self.headers.get("Authorization") == f"Bearer {state.token}":
                return True
            print(f"[host] 401 for {self.command} {self.path} (token not paired yet?)", flush=True)
            self.send_response(401)
            self.end_headers()
            return False

        def do_GET(self):
            if self.path != "/api/studio/next-command":
                self.send_response(404)
                self.end_headers()
                return
            if not self.authorized():
                return
            cmd = state.pop()
            body = json.dumps(cmd).encode() if cmd else b""
            if cmd:
                print(f"[host] sent #{cmd['id']} {describe(cmd)}", flush=True)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            kind = POST_PATHS.get(self.path)
            if kind is None:
                self.send_response(404)
                self.end_headers()
                return
            if not self.authorized():
                return
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY:
                self.send_response(413)
                self.end_headers()
                return
            body = self.rfile.read(length)
            state.save(kind, body)
            try:
                data = json.loads(body)
            except ValueError:
                data = None
            if kind == "ack" and isinstance(data, dict):
                verified = data.get("verified")
                extra = "" if verified is None else f", verified={verified}"
                print(
                    f"[host] ack #{data.get('id')}: applied={data.get('applied')}{extra}: {data.get('message')}",
                    flush=True,
                )
            elif kind == "trace" and isinstance(data, dict):
                print(f"[host] trace with {len(data.get('events') or [])} events", flush=True)
            else:
                print(f"[host] {kind}: {len(body)} bytes", flush=True)
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

    return Handler


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--patches", action="append", help="output of `arbiter patch --json`")
    parser.add_argument("--unverified", action="store_true", help="send patches without original_source")
    parser.add_argument("--harness", action="append", help="redteam=FILE, explorer=FILE or collusion=FILE")
    parser.add_argument("--command", action="append", help="a raw command as a JSON file")
    parser.add_argument("--token", help="session token to use (default: a new random one)")
    parser.add_argument("--out-dir", type=Path, help="save every ack, trace and result here")
    args = parser.parse_args()

    state = State(args.token or secrets.token_urlsafe(18), build_commands(args), args.out_dir)
    server = ThreadingHTTPServer((HOST, PORT), make_handler(state))
    print(f"[host] listening on http://{HOST}:{PORT}", flush=True)
    print(f"[host] token: {state.token}", flush=True)
    print(f"[host] {len(state.queue)} command(s) queued; type `requeue` or `quit`", flush=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        for line in sys.stdin:
            word = line.strip().lower()
            if word == "requeue":
                print(f"[host] queued {state.requeue()} command(s) again", flush=True)
            elif word in ("quit", "exit"):
                break
            elif word:
                print("[host] commands: requeue, quit", flush=True)
        else:
            # stdin closed (not a terminal): keep serving until interrupted.
            threading.Event().wait()
    except KeyboardInterrupt:
        pass
    server.shutdown()


if __name__ == "__main__":
    main()
