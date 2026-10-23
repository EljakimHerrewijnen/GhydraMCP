#!/usr/bin/env bash
# Local command-line access to the same stable controls used by the MCP tools.
set -euo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PYTHONPATH="$script_dir${PYTHONPATH:+:$PYTHONPATH}"
update_python="${GHYDRAMCP_PYTHON:-$script_dir/.venv/bin/python}"
if [[ ! -x "$update_python" ]]; then update_python=python3; fi
exec "$update_python" - "$@" <<'PYTHON'
import argparse
import json
import sys
import time

from bridge_mcp_hydra import plugin_update, plugin_update_status, plugin_rollback

parser = argparse.ArgumentParser(prog="reload_plugin.sh", description="Update a running GhydraMCP backend without restarting Ghidra.")
parser.add_argument("artifact", nargs="?", help="Local GhydraMCP-backend.jar (not an extension ZIP)")
action = parser.add_mutually_exclusive_group()
action.add_argument("--status", action="store_true")
action.add_argument("--rollback", action="store_true")
parser.add_argument("--port", type=int, default=8192)
parser.add_argument("--wait-seconds", type=int, default=30, help="Drain deadline, 0..300 seconds")
parser.add_argument("--force", action="store_true", help="Reload even when this artifact is already active")
parser.add_argument("--no-wait", action="store_true", help="Return after submitting the update")
args = parser.parse_args()
if args.artifact and (args.status or args.rollback):
    parser.error("Choose an artifact, --status, or --rollback")
if args.status:
    result = plugin_update_status(port=args.port)
elif args.rollback:
    result = plugin_rollback(wait_seconds=args.wait_seconds, port=args.port)
elif args.artifact:
    result = plugin_update(args.artifact, wait_seconds=args.wait_seconds, port=args.port, force=args.force)
else:
    parser.error("Supply a backend JAR, --status, or --rollback")

success = result.get("success", False)
if success and not args.status and not args.no_wait:
    job_id = result["result"]["id"]
    deadline = time.monotonic() + args.wait_seconds + 30
    while True:
        result = plugin_update_status(port=args.port)
        if not result.get("success"):
            success = False
            break
        job = result["result"].get("job") or {}
        if job.get("id") != job_id:
            result = {"success": False, "error": {"code": "JOB_REPLACED", "message": "Another update has replaced this job's status"}}
            success = False
            break
        if job.get("finished"):
            success = job.get("state") == "succeeded"
            break
        if time.monotonic() > deadline:
            result = {"success": False, "error": {"code": "POLL_TIMEOUT", "message": "Update is still running; check --status"}}
            success = False
            break
        time.sleep(0.2)
print(json.dumps(result, indent=2))
sys.exit(0 if success else 1)
PYTHON
