"""The MCP gateway between an AI agent and an MCP server."""
from __future__ import annotations

import argparse
import json
import sys


def cmd_mcp_gateway(args) -> int:
    from aisec.ai import mcp_gateway, mcp_scan
    from aisec.ai.guard import get_guard
    from aisec.core import sanitize

    pins = mcp_gateway.Pins(args.pins)
    if args.action == "run":
        command = args.server_command
        if not command and not args.upstream:
            print("give the server command after --, or --upstream <url> for a remote server", file=sys.stderr)
            return 2
        gateway = mcp_gateway.Gateway(args.name, pins, get_guard(args.guard), args.on_injection, args.log,
                                      args.trust_on_first_use, confirm_timeout=args.confirm_timeout)
        if args.upstream:
            from aisec.core.scope import ScopeError

            try:
                print(f"MCP gateway on http://{args.listen}/mcp -> {args.upstream}", file=sys.stderr)
                mcp_gateway.serve_http(gateway, args.listen, args.upstream, tuple(args.scope), args.authorized,
                                       confirm_timeout=args.confirm_timeout)
            except (ScopeError, ValueError) as exc:
                print(f"refused: {exc}", file=sys.stderr)
                return 2
            return 0
        return mcp_gateway.run_stdio(gateway, command)
    if args.action == "pending":
        servers = {args.name: pins.server(args.name)} if args.name else pins.data["servers"]
        for name, srv in servers.items():
            for tool, p in srv.get("pending", {}).items():
                was = "changed after approval" if tool in srv.get("tools", {}) else "new"
                print(f"{name}/{sanitize.terminal(tool)} ({was}, sha256 {p['sha256'][:12]})")
                for sig in p.get("signals", []):
                    print(f"    ! {sig['kind']}: {sanitize.terminal(sig['match'])}")
                print(f"    {sanitize.terminal(p.get('description', ''))[:300]}")
        return 0
    if not args.name:
        print("--name is required", file=sys.stderr)
        return 2
    if args.action == "policy":
        values = {"max_calls_per_minute": args.max_per_minute, "max_calls_per_session": args.max_per_session,
                  "confirm": args.confirm, "screen": args.screen, "secrets": args.secrets}
        tools = args.tool or [None]
        for tool in tools:
            current = pins.set_policy(args.name, tool, **{k: v for k, v in values.items() if v is not None})
            print(f"{args.name}/{tool or '(default)'}: {json.dumps(current)}")
        return 0
    if args.action == "approve":
        done = pins.approve(args.name, None if args.all else args.tool)
        print(f"approved: {', '.join(done) or 'nothing (no matching pending tool)'}")
        return 0 if done else 1
    tools = mcp_scan.load_tools(args.tools)
    print(f"pinned {len(tools)} tool(s) of {args.name}: {', '.join(pins.pin_list(args.name, tools))}")
    return 0


def register(sub) -> None:
    mg = sub.add_parser("mcp-gateway", help="stand between an AI agent and an MCP server: approved tools only, "
                                            "tool results screened for prompt injection")
    mg.add_argument("action", choices=["run", "pending", "approve", "pin", "policy"])
    mg.add_argument("--pins", default="mcp-pins.json", help="pin file (approved tool hashes and pending tools)")
    mg.add_argument("--name", help="server name in the pin file")
    mg.add_argument("--guard", default="heuristic", choices=["heuristic", "classifier", "combined", "layered"],
                    help="run: prompt-injection guard for tool results")
    mg.add_argument("--on-injection", default="block", choices=["block", "warn"],
                    help="run: withhold a flagged tool result, or pass it with a warning in front")
    mg.add_argument("--log", default="out/mcp-gateway.jsonl", help="run: decisions log (ingested by aisec run / watch)")
    mg.add_argument("--trust-on-first-use", action="store_true",
                    help="run: approve every tool of a server that has no pins yet (then changes are withheld)")
    mg.add_argument("--upstream", help="run: remote MCP server (Streamable HTTP) to stand in front of")
    mg.add_argument("--listen", default="127.0.0.1:8770", help="run --upstream: local address (loopback only)")
    mg.add_argument("--scope", action="append", default=[], help="run --upstream: non-lab host you may reach")
    mg.add_argument("--authorized", action="store_true", help="run --upstream: you may use this remote server")
    mg.add_argument("--confirm-timeout", type=float, default=300.0,
                    help="run: seconds the user has to answer a confirmation (over stdio, with a client of a "
                         "protocol before 2026-07-28, the call waits as long as it takes)")
    mg.add_argument("--tool", action="append", default=[], help="approve: tool to approve (repeatable)")
    mg.add_argument("--all", action="store_true", help="approve: every pending tool of the server")
    mg.add_argument("--tools", help="pin: saved tools/list result to approve as reviewed")
    mg.add_argument("--max-per-minute", type=int, help="policy: calls per minute at most (with --tool, or the default)")
    mg.add_argument("--max-per-session", type=int, help="policy: calls per gateway session at most")
    mg.add_argument("--confirm", action=argparse.BooleanOptionalAction, default=None,
                    help="policy: ask the user before each call (MCP elicitation)")
    mg.add_argument("--secrets", choices=["block", "warn", "off"],
                    help="policy: tool calls whose arguments carry a credential (default: block)")
    mg.add_argument("--screen", action=argparse.BooleanOptionalAction, default=None,
                    help="policy: screen the tool's results for prompt injection (default: yes)")
    mg.set_defaults(fn=cmd_mcp_gateway, server_command=[])  # run: everything after `--` is the server command
