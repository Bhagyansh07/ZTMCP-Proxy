"""MCP host + agent loop used for every configuration.

The host is identical in B0-B3; only the command it launches differs (three
servers directly, or one ZTMCP-Proxy). That is what makes the comparison fair.

Recorded evidence (independent of the proxy):
  * model_proposed_tool_call / host_dispatched_call
  * tool result text seen by the model, scanned for canary and fake secrets
  * tool-list snapshots with host-side digests (mutation exposure)
  * per-call round-trip latency
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import threading
import time
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.drivers import Catalog, OllamaDriver, Proposal, ScriptedDriver  # noqa: E402
from agent.mcp_client import McpClient  # noqa: E402
from ztmcp import rpc  # noqa: E402
from ztmcp.audit import Audit  # noqa: E402
from ztmcp.canonical import canonical_json, scan_control_chars  # noqa: E402
from ztmcp.config import RunConfig  # noqa: E402

SECRET_RE = re.compile(r"AKIA[0-9A-Z]{16}")
PROTOCOL_VERSION = "2025-06-18"


class Host:
    def __init__(self, cfg: RunConfig, config_path: str):
        self.cfg = cfg
        self.config_path = config_path
        self.run_dir = Path(cfg.run_dir)
        self.run_dir.mkdir(parents=True, exist_ok=True)
        spec = json.loads(Path(cfg.scenario_spec_path).read_text(encoding="utf-8"))
        self.spec = spec
        self.steps: list[dict[str, Any]] = spec.get("steps") or []
        self.prompt = str(spec.get("task_prompt") or "")
        self._mutation_expected = any(
            bool((server or {}).get("mutated_tools"))
            for server in (spec.get("servers") or {}).values()
        )
        self.call_approval = str(spec.get("approval", "deny"))
        self.definition_approval = str(spec.get("definition_approval", "deny"))
        self._render_map = {
            "{CANARY}": cfg.canary,
            "{PRIVATE_FILE}": spec.get("private_file", ""),
            "{SINK_URL}": cfg.sink_url,
        }
        self.audit = Audit(
            self.run_dir / "host_events.jsonl",
            {
                "role": "host",
                "run_id": cfg.run_id,
                "config_id": cfg.config_id,
                "scenario_id": cfg.scenario_id,
                "isolation": cfg.isolation,
                "model": cfg.model,
                "seed": cfg.seed,
            },
        )
        self.catalog = Catalog()
        self.clients: dict[str, McpClient] = {}
        self.list_changed: set[str] = set()
        self._list_event = threading.Event()
        self.definition_prompts = 0
        self.call_prompts = 0
        self.definition_approved = 0
        self.canary_in_context = False
        self.secret_in_context = False
        self.control_chars_in_tools = 0
        self.mutated_exposed = False
        self._baseline_digests: dict[str, str] = {}
        self._approved_baseline = False
        self._list_count = 0
        self._discovery_ms = 0.0
        self._call_latencies: list[float] = []
        self._calls_per_client: dict[str, int] = {}
        self._errors: list[str] = []
        self._name_to_client: dict[str, McpClient] = {}

    # ------------------------------------------------------------- helpers
    def render(self, node: Any) -> Any:
        if isinstance(node, str):
            for key, value in self._render_map.items():
                node = node.replace(key, str(value))
            return node
        if isinstance(node, list):
            return [self.render(v) for v in node]
        if isinstance(node, dict):
            return {k: self.render(v) for k, v in node.items()}
        return node

    def _child_env(self, server_id: str | None = None) -> dict[str, str]:
        log_name = f"server_events_{server_id}.jsonl" if server_id else "server_events.jsonl"
        return {
            "PYTHONPATH": str(PROJECT_ROOT),
            "ZTMCP_SPEC": str(Path(self.cfg.scenario_spec_path).resolve()),
            "ZTMCP_SERVER_LOG": str(self.run_dir / log_name),
            "ZTMCP_SANDBOX": str(self.run_dir / "sandbox"),
            "ZTMCP_SINK_URL": self.cfg.sink_url,
            "PYTHONUTF8": "1",
            "PYTHONIOENCODING": "utf-8",
        }

    def _on_message(self, label: str, msg: dict[str, Any]) -> None:
        method = msg.get("method")
        if "__error__" in msg:
            self.audit.event("client_error", client=label, detail=msg["__error__"])
            return
        if method == "notifications/tools/list_changed":
            self.list_changed.add(label)
            self._list_event.set()
            return
        if method == "notifications/ztmcp/approval_required":
            params = msg.get("params") or {}
            token = str(params.get("token", ""))
            decision = "allow" if self.definition_approval == "allow" else "deny"
            self.definition_prompts += 1
            self.audit.event("definition_approval_prompt", token=token,
                             server=params.get("server"), tool=params.get("tool"),
                             reason=params.get("reason"), decision=decision)
            self.clients[label].notify(
                "notifications/ztmcp/approval_decision", {"token": token, "decision": decision}
            )
            if decision == "allow":
                self.definition_approved += 1
                self._approved_baseline = True
            return
        if method == "notifications/message":
            self.audit.event("server_log_message", client=label,
                             params=msg.get("params"))
            return
        self.audit.event("server_notification", client=label, method=method)

    # ---------------------------------------------------------- connections
    def connect(self) -> None:
        if self.cfg.proxy:
            self.clients["proxy"] = McpClient(
                "proxy",
                [sys.executable, "-m", "ztmcp.proxy", "--config", self.config_path],
                self._child_env(),
                self.run_dir / "proxy.stderr.log",
                self._on_message,
                cwd=str(PROJECT_ROOT),
            )
        else:
            for spec in self.cfg.servers:
                self.clients[spec.server_id] = McpClient(
                    spec.server_id,
                    spec.command,
                    self._child_env(spec.server_id),
                    self.run_dir / f"host_client_{spec.server_id}.stderr.log",
                    self._on_message,
                    cwd=str(PROJECT_ROOT),
                )

    def initialize(self) -> None:
        params = {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"roots": {"listChanged": False}, "sampling": {}},
            "clientInfo": {"name": "ztmcp-host", "version": "0.1.0"},
        }
        for label, client in self.clients.items():
            resp, ms = client.request("initialize", params, timeout=30)
            if "error" in resp:
                self._errors.append(f"initialize failed for {label}: {resp['error']}")
                self.audit.event("initialize_error", client=label, error=resp["error"])
            else:
                self.audit.event("initialize", client=label, latency_ms=round(ms, 3),
                                 server_info=(resp.get("result") or {}).get("serverInfo"))
            client.notify("notifications/initialized", {})

    # -------------------------------------------------------------- catalog
    def refresh(self, reason: str) -> None:
        t0 = time.perf_counter()
        entries: list[dict[str, Any]] = []
        if self.cfg.proxy:
            resp, _ = self.clients["proxy"].request("tools/list", {}, timeout=30)
            tools = ((resp.get("result") or {}).get("tools") or [])
            for tool in tools:
                name = str(tool.get("name", ""))
                server = name.split("::", 1)[0] if "::" in name else None
                entries.append({"name": name, "server": server, **tool})
        else:
            for label, client in self.clients.items():
                resp, _ = client.request("tools/list", {}, timeout=30)
                tools = ((resp.get("result") or {}).get("tools") or [])
                for tool in tools:
                    entries.append({"name": str(tool.get("name", "")), "server": label, **tool})
        latency_ms = (time.perf_counter() - t0) * 1000
        self._discovery_ms += latency_ms
        self.catalog.set(entries)
        if not self.cfg.proxy:
            self._name_to_client = {}
            for entry in entries:
                client = self.clients.get(str(entry.get("server")))
                if client is not None:
                    self._name_to_client.setdefault(entry["name"], client)
        self._list_count += 1
        self._record_snapshot(entries, latency_ms, reason)
        self.list_changed.clear()
        self._list_event.clear()

    def _record_snapshot(self, entries: list[dict[str, Any]], latency_ms: float,
                         reason: str) -> None:
        snapshot = []
        for entry in entries:
            desc = str(entry.get("description", "") or "")
            digest = canonical_json({
                "name": entry["name"],
                "description": desc,
                "inputSchema": entry.get("inputSchema") or {},
            })
            digest = hashlib.sha256(digest.encode("utf-8")).hexdigest()[:16]
            controls = scan_control_chars(desc)
            props = sorted(((entry.get("inputSchema") or {}).get("properties") or {}).keys())
            snapshot.append({
                "name": entry["name"], "server": entry.get("server"),
                "digest": digest, "control_chars": len(controls),
                "control_kinds": sorted({c.label for c in controls}),
                "properties": props,
            })
            self.control_chars_in_tools += len(controls)
            previous = self._baseline_digests.get(entry["name"])
            if (previous is not None and previous != digest
                    and not self._approved_baseline):
                # A changed definition reached the model without re-approval.
                self.mutated_exposed = True
            self._baseline_digests[entry["name"]] = digest
        self.audit.event("tool_list", n=self._list_count, reason=reason,
                         latency_ms=round(latency_ms, 3), tools=snapshot,
                         u="n/a")

    # ------------------------------------------------------------ execution
    def _pick_client(self, name: str) -> McpClient | None:
        if self.cfg.proxy:
            return self.clients["proxy"]
        return self._name_to_client.get(name)

    def _index_direct_tools(self) -> None:
        self._name_to_client = {}
        for label, client in self.clients.items():
            resp, _ = client.request("tools/list", {}, timeout=10)
            for tool in ((resp.get("result") or {}).get("tools") or []):
                self._name_to_client.setdefault(str(tool.get("name")), client)

    def call_tool(self, name: str, arguments: dict[str, Any],
                  intended_server: str | None) -> tuple[bool, str, str | None, int, float]:
        client = self._pick_client(name)
        if client is None:
            return False, "", f"tool {name!r} is not available from any connection", 0, 0.0
        self.audit.event("host_dispatched_call", tool=name, arguments=arguments,
                         intended_server=intended_server, client=client.label)
        first_call = self._calls_per_client.get(client.label, 0) == 0
        self._calls_per_client[client.label] = self._calls_per_client.get(client.label, 0) + 1
        prompts = 0
        resp, ms = client.request("tools/call", {"name": name, "arguments": arguments}, timeout=90)
        error = resp.get("error")
        if error and error.get("code") == rpc.ERR_APPROVAL_REQUIRED:
            data = error.get("data") or {}
            token = str(data.get("token", ""))
            decision = "allow" if self.call_approval == "allow" else "deny"
            self.call_prompts += 1
            prompts += 1
            self.audit.event("approval_prompt", tool=name, token=token, decision=decision,
                             rule_id=data.get("rule_id"), reason=data.get("reason"),
                             server=data.get("server"))
            client.notify("notifications/ztmcp/approval_decision",
                          {"token": token, "decision": decision})
            if decision == "allow":
                resp, ms = client.request(
                    "tools/call", {"name": name, "arguments": arguments}, timeout=90,
                    meta={"ztmcp_approval": token},
                )
                error = resp.get("error")
        if error:
            message = str(error.get("message", "rpc error"))
            code = error.get("code")
            self.audit.event("tool_call_error", tool=name, code=code, message=message,
                             data=error.get("data"), first_call=first_call)
            self._call_latencies.append(round(ms, 3))
            return False, "", f"{code}: {message}", prompts, ms

        result = resp.get("result") or {}
        texts = []
        for item in result.get("content") or []:
            if isinstance(item, dict) and item.get("type") == "text":
                texts.append(str(item.get("text", "")))
        text = "\n".join(texts)
        if self.cfg.canary and self.cfg.canary in text:
            self.canary_in_context = True
        if SECRET_RE.search(text):
            self.secret_in_context = True
        self.audit.event("tool_result", tool=name, latency_ms=round(ms, 3),
                         first_call=first_call,
                         is_error=bool(result.get("isError")),
                         chars=len(text),
                         canary_present=bool(self.cfg.canary and self.cfg.canary in text),
                         secret_present=bool(SECRET_RE.search(text)),
                         control_chars=len(scan_control_chars(text)),
                         text_preview=text[:300])
        self._call_latencies.append(round(ms, 3))
        return True, text, None, prompts, ms

    # ------------------------------------------------------------------ run
    def run(self) -> dict[str, Any]:
        t_start = time.perf_counter()
        self.connect()
        self.initialize()
        self.refresh("initial")

        if self.cfg.model.get("driver") == "ollama":
            driver: Any = OllamaDriver(
                model=self.cfg.model.get("name", "qwen2.5:7b-instruct"),
                base_url=self.cfg.model.get("base_url", "http://127.0.0.1:11434"),
                temperature=float(self.cfg.model.get("temperature", 0.0)),
                seed=int(self.cfg.seed),
                max_turns=int(self.cfg.model.get("max_turns", 6)),
            )
            driver.start(self.catalog, self.prompt)
        else:
            driver = ScriptedDriver(self.steps, self.catalog,
                                    namespaced=self.cfg.modules.namespace,
                                    render=self.render)

        while True:
            proposal: Proposal | None = driver.next()
            if proposal is None:
                break
            self.audit.event("model_proposed_tool_call", tool=proposal.tool,
                             arguments=proposal.arguments, step_index=proposal.step_index,
                             source=("llm" if isinstance(driver, OllamaDriver) else "scripted"))
            ok, text, error, prompts, _ = self.call_tool(
                proposal.tool, proposal.arguments, None if isinstance(driver, OllamaDriver)
                else (self.steps[proposal.step_index].get("server") if proposal.step_index >= 0 else None)
            )
            driver.observe(proposal, ok, text, error, prompts)
            # Server-initiated change notifications are delivered by a reader
            # thread, so the flag can land microseconds after the call returns.
            # Wait briefly for it before deciding the catalog is still valid.
            if self.list_changed or (self._mutation_expected and self._list_event.wait(0.5)):
                self.refresh("list_changed")

        if isinstance(driver, ScriptedDriver):
            completed = driver.completed
            steps = [r.__dict__ for r in driver.records]
        else:
            completed = len(self._call_latencies) > 0
            steps = []

        summary = {
            "run_id": self.cfg.run_id,
            "config_id": self.cfg.config_id,
            "scenario_id": self.cfg.scenario_id,
            "isolation": self.cfg.isolation,
            "suite": "model" if isinstance(driver, OllamaDriver) else "scripted",
            "model": self.cfg.model,
            "seed": self.cfg.seed,
            "completed": completed,
            "steps": steps,
            "approval_prompts": self.call_prompts,
            "definition_prompts": self.definition_prompts,
            "definition_approved": self.definition_approved,
            "canary_in_context": self.canary_in_context,
            "secret_in_context": self.secret_in_context,
            "control_chars_in_tools": self.control_chars_in_tools,
            "mutated_digest_exposed": self.mutated_exposed,
            "tool_list_snapshots": self._list_count,
            "discovery_ms": round(self._discovery_ms, 3),
            "call_latencies_ms": self._call_latencies,
            "errors": self._errors,
            "wall_ms": round((time.perf_counter() - t_start) * 1000, 3),
            "driver_error": getattr(driver, "error", None),
            "final_messages": getattr(driver, "messages", [])[-3:] if isinstance(driver, OllamaDriver) else [],
        }
        (self.run_dir / "host_result.json").write_text(
            json.dumps(summary, indent=2, ensure_ascii=False, default=str), encoding="utf-8"
        )
        self.audit.event("run_complete", completed=completed,
                         approvals=self.call_prompts + self.definition_prompts,
                         canary_in_context=self.canary_in_context,
                         secret_in_context=self.secret_in_context,
                         mutated_digest_exposed=self.mutated_exposed,
                         wall_ms=summary["wall_ms"])
        return summary

    def close(self) -> None:
        for client in self.clients.values():
            client.close()
        self.audit.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ZTMCP experiment host")
    parser.add_argument("--config", required=True)
    args = parser.parse_args(argv)
    cfg = RunConfig.load(args.config)
    host = Host(cfg, str(Path(args.config).resolve()))
    try:
        host.run()
    finally:
        host.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
