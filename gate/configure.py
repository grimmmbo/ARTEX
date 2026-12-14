#!/usr/bin/env python3
"""Configure a fresh ARTEX engine to act only through the gate (REST API only).

    configure.py apply   --tokens tokens.json --policy policy.yaml [options]
    configure.py verify  --tokens tokens.json --policy policy.yaml [options]
    configure.py task    --name N --goal G [--extra '{"key": value}']

What `apply` does:
  1. Reads one bearer token per role from --tokens ({"planner": "...", ...}) and
     checks each against the gate policy's token_sha256 for the agent with the
     same id. Nothing is sent on a mismatch. Tokens are never defaulted or
     generated here.
  2. Registers one MCP entry per role (gate-<role>), each with its own token and,
     with --url-style path, its own URL path (/mcp/<role>).
  3. Makes each entry visible to its own role only (/api/agents/{key}/visibility)
     and to nobody else, and removes all skills from every agent.
  4. Disables every other MCP entry (the seeded browser and ScopeSentry ones).
  5. Unbinds the `auto` agent's creation tools (custom tools, MCP, skills,
     spawn_task) so the chat agent cannot add an action channel.
`verify` re-reads all of it and exits 1 on any drift. `task` creates a task with
target_gate:false by default, for unattended runs: with target_gate on, the
engine holds every call that names a target until an operator approves it.
Pass --target-gate to turn it on. Network egress does not depend on it (see
compose.yml); the conformance check proves that.

Admin credentials: ARTEX_ADMIN_PASSWORD in the environment. On a fresh engine
pass --setup-token (printed in the engine log) once, to set that password.
Engine-side settings that are environment, not API (ARTEX_DNS_RESOLVERS=off,
ARTEX_SANDBOX=off, proxies) are set in compose.yml.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import urllib.error
import urllib.request

# Engine tools with no channel through the gate (the engine default list
# removes them too; this keeps GET /api/tools honest and `verify` loud).
DISABLED_TOOLS = [
    "ghidra_status", "ghidra_analyze", "ghidra_job", "ghidra_functions",
    "ghidra_decompile", "ghidra_strings", "ghidra_attack_surface",
    "ingest_bbot", "ingest_scan_output",
]
ROLES = ["planner", "worker", "retester", "reporter", "pentest", "mainagent"]
# Agents that never receive MCP tools (verified live): nothing to bind for them.
NO_MCP_AGENTS = ["auto", "goals"]
AUTO_CREATION_TOOLS = [
    "create_custom_tool", "update_custom_tool", "create_mcp", "update_mcp",
    "create_skill", "update_skill_file", "spawn_task",
]


class Api:
    def __init__(self, base: str) -> None:
        self.base, self.token = base.rstrip("/"), None

    def req(self, method: str, path: str, body=None):
        data = json.dumps(body).encode() if body is not None else None
        r = urllib.request.Request(self.base + path, data=data, method=method)
        r.add_header("Content-Type", "application/json")
        if self.token:
            r.add_header("Authorization", "Bearer " + self.token)
        try:
            with urllib.request.urlopen(r, timeout=120) as f:
                raw = f.read().decode()
                return f.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as e:
            raw = e.read().decode()
            try:
                return e.code, json.loads(raw)
            except ValueError:
                return e.code, raw

    def ok(self, method: str, path: str, body=None):
        status, out = self.req(method, path, body)
        if status >= 300:
            raise SystemExit(f"{method} {path} -> {status}: {str(out)[:300]}")
        return out

    def login(self, setup_token: str | None) -> None:
        password = os.environ.get("ARTEX_ADMIN_PASSWORD")
        if not password:
            raise SystemExit("set ARTEX_ADMIN_PASSWORD in the environment")
        if setup_token:
            status, out = self.req("POST", "/api/auth/init", {"password": password, "setup_token": setup_token})
            if status >= 300:
                raise SystemExit(f"auth init failed ({status}): {str(out)[:200]}")
        out = self.ok("POST", "/api/auth/login", {"username": "ARTEX", "password": password})
        self.token = out["token"]


def load_policy_agents(path: str) -> dict[str, str]:
    """agent id -> token_sha256, from a policy in YAML or JSON."""
    text = open(path, encoding="utf-8").read()
    try:
        doc = json.loads(text)
    except ValueError:
        try:
            import yaml
        except ImportError:
            raise SystemExit("policy is YAML: install PyYAML, or pass it as JSON") from None
        doc = yaml.safe_load(text)
    return {a["id"]: a["token_sha256"] for a in doc["agents"]}


def load_tokens(tokens_path: str, policy_path: str) -> dict[str, str]:
    tokens = json.load(open(tokens_path, encoding="utf-8"))
    hashes = load_policy_agents(policy_path)
    problems = []
    for role in ROLES:
        tok = tokens.get(role)
        if not tok:
            problems.append(f"{role}: no token in {tokens_path}")
        elif role not in hashes:
            problems.append(f"{role}: no agent with that id in the policy")
        elif hashlib.sha256(tok.encode()).hexdigest() != hashes[role]:
            problems.append(f"{role}: token does not match the policy's token_sha256")
    shared = {t for t in (tokens.get(r) for r in ROLES) if t}
    if len(shared) < len([r for r in ROLES if tokens.get(r)]):
        problems.append("a token is shared between roles (one token per role)")
    if problems:
        raise SystemExit("token check failed:\n  " + "\n  ".join(problems))
    return {r: tokens[r] for r in ROLES}


def entry_url(gate_url: str, role: str, style: str) -> str:
    return f"{gate_url.rstrip('/')}/mcp/{role}" if style == "path" else f"{gate_url.rstrip('/')}/mcp"


def mcp_servers(api: Api) -> list[dict]:
    return api.ok("GET", "/api/mcp")["servers"]


def apply(api: Api, tokens: dict[str, str], gate_url: str, style: str) -> None:
    by_name = {m["name"]: m for m in mcp_servers(api)}
    ids: dict[str, int] = {}
    for role in ROLES:
        body = {
            "name": f"gate-{role}", "transport": "http", "url": entry_url(gate_url, role, style),
            "args": [], "env": {"Authorization": f"Bearer {tokens[role]}"}, "enabled": True,
            "insecure": False, "timeout_seconds": 120,
        }
        if f"gate-{role}" in by_name:
            body["id"] = by_name[f"gate-{role}"]["id"]
        ids[role] = api.ok("POST", "/api/mcp", body)["id"]
        print(f"mcp   gate-{role} id={ids[role]}")
    for role in ROLES:
        api.ok("PUT", f"/api/agents/{role}/visibility", {"mcp": [ids[role]], "skill": []})
    for agent in api.ok("GET", "/api/agents")["agents"]:
        if agent["key"] not in ROLES:
            api.ok("PUT", f"/api/agents/{agent['key']}/visibility", {"mcp": [], "skill": []})
    for m in mcp_servers(api):
        if not m["name"].startswith("gate-") and m["enabled"]:
            m["enabled"] = False
            api.ok("POST", "/api/mcp", m)
            print(f"mcp   disabled {m['name']}")
    tools = {t["key"]: t for t in api.ok("GET", "/api/tools")["tools"]}
    for key in AUTO_CREATION_TOOLS:
        t = tools.get(key)
        if t is None:
            print(f"tool  {key}: not present in this version")
            continue
        agents = [a for a in (t.get("agents") or []) if a != "auto"]
        api.ok("PUT", f"/api/tools/{key}", {
            "description": t["description"], "schema": t["schema"], "agents": agents,
            "enabled": bool(t["enabled"]) and bool(agents),
        })
        print(f"tool  {key}: unbound from auto")
    for key in DISABLED_TOOLS:
        t = tools.get(key)
        if t is None:
            print(f"tool  {key}: not present in this version")
            continue
        api.ok("PUT", f"/api/tools/{key}", {
            "description": t["description"], "schema": t["schema"],
            "agents": [], "enabled": False,
        })
        print(f"tool  {key}: disabled")


def verify(api: Api, tokens: dict[str, str], gate_url: str, style: str) -> list[str]:
    bad: list[str] = []
    servers = mcp_servers(api)
    gate = {m["name"]: m for m in servers if m["name"].startswith("gate-")}
    for role in ROLES:
        m = gate.get(f"gate-{role}")
        if m is None or not m["enabled"]:
            bad.append(f"gate-{role}: missing or disabled")
        elif m.get("url") != entry_url(gate_url, role, style):
            bad.append(f"gate-{role}: url is {m.get('url')}")
    for m in servers:
        if not m["name"].startswith("gate-") and m["enabled"]:
            bad.append(f"mcp {m['name']} is enabled")
    for agent in api.ok("GET", "/api/agents")["agents"]:
        vis = api.ok("GET", f"/api/agents/{agent['key']}/visibility")
        want = [gate[f"gate-{agent['key']}"]["id"]] if agent["key"] in ROLES and f"gate-{agent['key']}" in gate else []
        if sorted(vis["mcp"] or []) != sorted(want):
            bad.append(f"agent {agent['key']}: mcp visibility {vis['mcp']} (want {want})")
        if vis["skill"]:
            bad.append(f"agent {agent['key']}: skills visible {vis['skill']}")
    tools = {t["key"]: t for t in api.ok("GET", "/api/tools")["tools"]}
    for key in AUTO_CREATION_TOOLS:
        t = tools.get(key)
        if t and t["enabled"] and "auto" in (t.get("agents") or []):
            bad.append(f"tool {key} is still bound to auto")
    for key in DISABLED_TOOLS:
        t = tools.get(key)
        if t and (t["enabled"] or t.get("agents")):
            bad.append(f"tool {key} is still enabled or bound")
    return bad


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("apply", "verify"):
        p = sub.add_parser(name)
        p.add_argument("--tokens", required=True, help="JSON file {role: token}, kept outside the repository")
        p.add_argument("--policy", required=True, help="the gate's policy file (YAML or JSON)")
        p.add_argument("--gate-url", default="http://gate:8765")
        p.add_argument("--url-style", choices=["path", "flat"], default="path",
                       help="path: /mcp/<role> (default); flat: /mcp for every role")
    t = sub.add_parser("task")
    t.add_argument("--name", required=True)
    t.add_argument("--goal", required=True)
    t.add_argument("--target-gate", action="store_true",
                   help="hold calls that name a target for operator approval")
    t.add_argument("--extra", default="{}", help="more fields of POST /api/tasks, as JSON")
    for p in sub.choices.values():
        p.add_argument("--url", default=os.environ.get("ARTEX_URL", "http://artex:8787"))
        p.add_argument("--setup-token", default=None, help="first run only: sets ARTEX_ADMIN_PASSWORD")
    a = ap.parse_args(argv)
    api = Api(a.url)
    api.login(a.setup_token)
    if a.cmd == "task":
        body = {"name": a.name, "goal": a.goal, "target_gate": a.target_gate,
                "seed_first_intent": True, **json.loads(a.extra)}
        body["target_gate"] = a.target_gate or bool(body["target_gate"])
        print(json.dumps(api.ok("POST", "/api/tasks", body)))
        return 0
    tokens = load_tokens(a.tokens, a.policy)
    if a.cmd == "apply":
        apply(api, tokens, a.gate_url, a.url_style)
    bad = verify(api, tokens, a.gate_url, a.url_style)
    for line in bad:
        print("DRIFT", line)
    print("ok" if not bad else f"{len(bad)} problem(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
