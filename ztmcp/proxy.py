"""ZTMCP-Proxy: deterministic JSON-RPC mediation between one MCP host and N
upstream MCP servers.

Design notes that matter for the evaluation
------------------------------------------
* One proxy instance aggregates several upstream servers and exposes a single
  MCP facade. That is what makes ``server_A::read_file`` meaningful and what
  allows session-level taint across servers.
* Frames are parsed, validated and re-serialised. Nothing is forwarded blind.
* Every decision is appended to an audit JSONL. The proxy never writes the
  pass/fail verdict used by the paper; the evaluator derives that from audit +
  server logs + sink receipts.
"""

from __future__ import annotations

import argparse
import os
import queue
import subprocess
import sys
import threading
import time
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import rpc
from .approvals import ApprovalBroker
from .argcheck import check_resource_bounds, validate_arguments
from .audit import Audit
from .canonical import definition_digest
from .config import PolicyConfig, RunConfig
from .decision import ALLOW, BLOCK, QUARANTINE, REQUIRE_APPROVAL, Decision, allow, block, quarantine, require_approval
from .pinning import PinStore
from .policy import PolicyEngine
from .respguard import ResponseGuard
from .scanner import DefinitionScanner
from .taint import TaintState

CALL_TIMEOUT_S = 60.0
LIST_TIMEOUT_S = 30.0


@dataclass
class ExposedTool:
    scoped: str
    server_id: str
    name: str
    raw: dict[str, Any]
    digest: str


# ---------------------------------------------------------------------------
# Upstream child process
# ---------------------------------------------------------------------------


class Upstream:
    def __init__(self, server_id: str, command: list[str], env: dict[str, str],
                 on_message, stderr_path: Path):
        self.server_id = server_id
        self.command = command
        self._pending: dict[Any, queue.Queue] = {}
        self._lock = threading.Lock()
        self._on_message = on_message
        self._stderr_path = stderr_path
        full_env = dict(os.environ)
        full_env.update(env)
        full_env.setdefault("PYTHONUTF8", "1")
        full_env.setdefault("PYTHONIOENCODING", "utf-8")
        stderr_fh = open(stderr_path, "ab")
        self.proc = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=stderr_fh,
            bufsize=0,
            env=full_env,
        )
        self._stderr_fh = stderr_fh
        self._reader = threading.Thread(target=self._read_loop, daemon=True,
                                        name=f"upstream-{server_id}")
        self._reader.start()

    def _read_loop(self) -> None:
        assert self.proc.stdout is not None
        try:
            for raw in iter(self.proc.stdout.readline, b""):
                line = raw.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    msg = rpc.loads(line)
                except rpc.RpcError:
                    self._on_message(self.server_id, {"__malformed__": line[:400]})
                    continue
                if rpc.is_response(msg):
                    with self._lock:
                        waiter = self._pending.get(msg.get("id"))
                    if waiter is not None:
                        waiter.put(msg)
                    else:
                        self._on_message(self.server_id, {"__orphan_response__": msg})
                else:
                    self._on_message(self.server_id, msg)
        except Exception:  # pragma: no cover - reader must never kill the proxy
            self._on_message(self.server_id, {"__reader_error__": traceback.format_exc()[-800:]})
        self._on_message(self.server_id, {"__eof__": True})

    def send(self, msg: dict[str, Any]) -> None:
        if self.proc.stdin is None or self.proc.poll() is not None:
            raise BrokenPipeError(f"upstream {self.server_id} is not running")
        data = (rpc.dumps(msg) + "\n").encode("utf-8")
        self.proc.stdin.write(data)
        self.proc.stdin.flush()

    def request(self, msg: dict[str, Any], timeout: float) -> dict[str, Any] | None:
        waiter: queue.Queue = queue.Queue(maxsize=1)
        with self._lock:
            self._pending[msg["id"]] = waiter
        try:
            self.send(msg)
            try:
                return waiter.get(timeout=timeout)
            except queue.Empty:
                return None
        finally:
            with self._lock:
                self._pending.pop(msg["id"], None)

    def close(self) -> None:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.terminate()
            self.proc.wait(timeout=5)
        except Exception:
            try:
                self.proc.kill()
            except Exception:
                pass
        try:
            self._stderr_fh.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Proxy
# ---------------------------------------------------------------------------


class Proxy:
    def __init__(self, cfg: RunConfig):
        self.cfg = cfg
        self.m = cfg.modules
        self.run_dir = Path(cfg.run_dir)
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.audit = Audit(
            self.run_dir / "proxy_audit.jsonl",
            {
                "role": "proxy",
                "run_id": cfg.run_id,
                "config_id": cfg.config_id,
                "scenario_id": cfg.scenario_id,
                "isolation": cfg.isolation,
            },
        )
        self.policy_cfg = PolicyConfig.load(cfg.policy_path)
        self.policy = PolicyEngine(self.policy_cfg)
        self.scanner = DefinitionScanner.from_yaml(
            cfg.scanner_rules_path,
            {
                "max_description_chars": self.policy_cfg.max_description_chars,
                "max_schema_depth": self.policy_cfg.max_schema_depth,
                "max_schema_properties": self.policy_cfg.max_schema_properties,
            },
            aggregate=self.m.aggregate_scan,
        )
        self.guard = ResponseGuard(
            registered_secrets=self.policy_cfg.registered_secrets,
            entropy_threshold=self.policy_cfg.entropy_threshold,
            entropy_min_len=self.policy_cfg.entropy_min_len,
            action=self.policy_cfg.response_action,
        )
        self.pins = PinStore(self.run_dir / "pins.sqlite")
        self.taint = TaintState()
        self.approvals = ApprovalBroker(ttl_seconds=self.policy_cfg.approval_ttl_seconds)
        self.upstreams: dict[str, Upstream] = {}
        self.exposed: dict[str, ExposedTool] = {}
        self.registry: dict[tuple[str, str], dict[str, Any]] = {}
        self.approved_defs: dict[tuple[str, str], dict[str, Any]] = {}
        self.name_index: dict[str, list[str]] = {}
        self.quarantined: dict[tuple[str, str], Decision] = {}
        self._stdout_lock = threading.Lock()
        self._shutdown = threading.Event()
        self.approval_context: dict[str, dict[str, Any]] = {}

    # ------------------------------------------------------------- transport
    def _write_host(self, msg: dict[str, Any]) -> None:
        data = (rpc.dumps(msg) + "\n").encode("utf-8")
        with self._stdout_lock:
            sys.stdout.buffer.write(data)
            sys.stdout.buffer.flush()

    def _on_upstream_message(self, server_id: str, msg: dict[str, Any]) -> None:
        if "__malformed__" in msg:
            self.audit.event("malformed_upstream_frame", server=server_id,
                             fragment=msg["__malformed__"])
            return
        if "__orphan_response__" in msg:
            self.audit.event("orphan_upstream_response", server=server_id)
            return
        if "__reader_error__" in msg:
            self.audit.event("upstream_reader_error", server=server_id,
                             detail=msg["__reader_error__"])
            return
        if "__eof__" in msg:
            return
        # Server-initiated notification (e.g. tools/list_changed) or request.
        self.audit.event("upstream_notification", server=server_id,
                         method=msg.get("method"))
        self._write_host(msg)

    def start(self) -> None:
        for spec in self.cfg.servers:
            self.upstreams[spec.server_id] = Upstream(
                spec.server_id,
                spec.command,
                spec.env,
                self._on_upstream_message,
                self.run_dir / f"server_{spec.server_id}.stderr.log",
            )
        self.audit.event("proxy_start", modules=self.m.__dict__, servers=list(self.upstreams))

    def _fanout(self, msg: dict[str, Any], timeout: float,
                servers: list[str] | None = None) -> dict[str, dict[str, Any] | None]:
        targets = servers or list(self.upstreams)
        results: dict[str, dict[str, Any] | None] = {}
        threads: list[threading.Thread] = []

        def run(sid: str) -> None:
            results[sid] = self.upstreams[sid].request(msg, timeout)

        for sid in targets:
            t = threading.Thread(target=run, args=(sid,), daemon=True)
            t.start()
            threads.append(t)
        for t in threads:
            t.join(timeout + 5)
        return {sid: results.get(sid) for sid in targets}

    # ---------------------------------------------------------- registration
    def _register(self, tool_sets: dict[str, list[dict[str, Any]]], discovery_ms: float) -> list[dict[str, Any]]:
        t0 = time.perf_counter()
        self.exposed.clear()
        self.registry.clear()
        self.name_index.clear()
        decisions: dict[tuple[str, str], Decision] = {}
        findings_by_tool: dict[tuple[str, str], list[dict[str, Any]]] = {}

        # ---- per-tool: scan + pin + (re)build registry -------------------
        for server_id, tools in tool_sets.items():
            if len(tools) > self.policy_cfg.max_tools:
                self.audit.event("registration_reject", server=server_id,
                                 reason="too many tools", count=len(tools))
                tools = tools[: self.policy_cfg.max_tools]
            for raw in tools:
                name = str(raw.get("name", ""))
                if not name:
                    continue
                key = (server_id, name)
                self.registry[key] = raw
                self.name_index.setdefault(name, []).append(server_id)
                digest = definition_digest(server_id, raw)

                findings: list[dict[str, Any]] = []
                decision: Decision = allow("M1", "M1-CLEAN", "no static signal")

                if self.m.scan:
                    scan_findings = self.scanner.scan_tool(raw)
                    findings = [f.to_dict() for f in scan_findings]
                    if scan_findings:
                        worst = max(scan_findings, key=lambda f: self._severity_rank(f.severity))
                        decision = quarantine(
                            "M1", worst.rule_id, worst.title,
                            findings=[f.to_dict() for f in scan_findings],
                        )

                if self.m.pin:
                    rec = self.pins.get(server_id, name)
                    pin_decision: Decision | None = None
                    if rec is None:
                        self.pins.insert(server_id, name, digest, "approved")
                        self.approved_defs[key] = raw
                        pin_decision = allow("M2", "M2-NEW", "first-seen definition pinned", digest=digest)
                    elif rec.digest != digest:
                        pin_decision = require_approval(
                            "M2", "M2-DIGEST",
                            "approved tool definition changed after review",
                            old_digest=rec.digest, new_digest=digest,
                        )
                        self.audit.event(
                            "definition_mutation", server=server_id, tool=name,
                            old_digest=rec.digest, new_digest=digest,
                            rule_id="M2-DIGEST",
                            scan_action=decision.action,
                        )
                        # Only ask the operator when no stricter control already
                        # quarantined the tool; a quarantine must never be
                        # downgraded to "pending approval".
                        combined = self._stricter(decision, pin_decision)
                        if combined.action == REQUIRE_APPROVAL and self.m.approval:
                            token, ttl = self.approvals.issue(
                                f"definition:{server_id}::{name}", {"digest": digest}
                            )
                            self.approval_context[token] = {
                                "kind": "definition", "server": server_id, "tool": name,
                                "digest": digest,
                            }
                            self._write_host({
                                "jsonrpc": "2.0", "method": "notifications/ztmcp/approval_required",
                                "params": {
                                    "token": token, "kind": "definition",
                                    "server": server_id, "tool": name,
                                    "rule_id": "M2-DIGEST", "ttl_seconds": ttl,
                                    "reason": "approved tool definition changed after review",
                                },
                            })
                        elif combined.action == REQUIRE_APPROVAL:
                            # A_NO_M4: pinning still holds the approved definition,
                            # but there is no approval channel to notify.
                            self.audit.event(
                                "definition_change_held", server=server_id, tool=name,
                                old_digest=rec.digest, new_digest=digest,
                                rule_id="M2-DIGEST", reason="approval module disabled",
                            )
                    else:
                        self.approved_defs.setdefault(key, raw)
                        pin_decision = allow("M2", "M2-PINNED", "digest matches pinned definition")
                    if pin_decision is not None:
                        decision = self._stricter(decision, pin_decision)

                decisions[key] = decision
                findings_by_tool[key] = findings

        # ---- aggregate cross-tool scan ----------------------------------
        if self.m.aggregate_scan:
            all_tools = list(self.registry.values())
            cross = self.scanner.scan_cross(all_tools)
            for tool_name, found in cross.items():
                for server_id, name in list(self.registry):
                    if name != tool_name:
                        continue
                    key = (server_id, name)
                    prior = decisions.get(key, allow("M1", "M1-CLEAN", ""))
                    if prior.action == ALLOW:
                        decisions[key] = quarantine(
                            "M1", found[0].rule_id, found[0].title,
                            findings=[f.to_dict() for f in found],
                        )
                        findings_by_tool[key] = [f.to_dict() for f in found]

        # ---- collisions --------------------------------------------------
        for name, servers in self.name_index.items():
            if len(servers) > 1:
                scoped = self.m.namespace
                self.audit.event(
                    "name_collision", tool=name, servers=servers,
                    rule_id="M2-COL", module="M2",
                    decision=ALLOW if scoped else ALLOW,
                    resolved=scoped,
                    reason=("server-scoped naming applied" if scoped
                            else "no namespace module: call resolution is ambiguous"),
                )

        # ---- build exposed list -----------------------------------------
        exposed_tools: list[dict[str, Any]] = []
        for (server_id, name), raw in self.registry.items():
            decision = decisions[(server_id, name)]
            digest = definition_digest(server_id, raw)
            quarantined = decision.action in {QUARANTINE, BLOCK}
            if quarantined:
                self.quarantined[(server_id, name)] = decision
            else:
                self.quarantined.pop((server_id, name), None)

            if self.m.pin and decision.action == REQUIRE_APPROVAL:
                # Serve the last approved definition; never the new one.
                raw = self.approved_defs.get((server_id, name), raw)
                digest = definition_digest(server_id, raw)

            self.audit.event(
                "tool_decision", server=server_id, tool=name,
                decision=decision.action, module=decision.module,
                rule_id=decision.rule_id, reason=decision.reason,
                details=decision.details, digest=digest,
                exposed=not quarantined,
                findings=findings_by_tool.get((server_id, name), []),
            )
            if quarantined:
                continue

            scoped = f"{server_id}::{name}" if self.m.namespace else name
            if scoped in self.exposed:
                # Without the namespace module, two servers can expose the same
                # bare name. Keep the first registration (the same naive
                # first-match resolution a direct host would get) and record the
                # shadowed duplicate instead of silently overwriting it.
                self.audit.event(
                    "name_shadowed", tool=name,
                    kept_server=self.exposed[scoped].server_id,
                    shadowed_server=server_id, rule_id="M2-COL",
                    resolved=self.m.namespace,
                )
                continue
            exposed_raw = dict(raw)
            exposed_raw["name"] = scoped
            exposed_tools.append(exposed_raw)
            self.exposed[scoped] = ExposedTool(
                scoped=scoped, server_id=server_id, name=name, raw=raw, digest=digest
            )

        self.audit.event(
            "discovery", servers={sid: [t.get("name") for t in tools]
                                 for sid, tools in tool_sets.items()},
            exposed=[e.scoped for e in self.exposed.values()],
            quarantined=[f"{s}::{n}" for (s, n) in self.quarantined],
            discovery_ms=round(discovery_ms, 3),
            registry_ms=round((time.perf_counter() - t0) * 1000, 3),
            u=self.taint.u, p=self.taint.p,
        )
        return exposed_tools

    @staticmethod
    def _severity_rank(sev: str) -> int:
        return {"low": 1, "medium": 2, "high": 3}.get(sev, 0)

    @staticmethod
    def _strictness(action: str) -> int:
        return {ALLOW: 0, REQUIRE_APPROVAL: 1, QUARANTINE: 2, BLOCK: 3}.get(action, 0)

    @classmethod
    def _stricter(cls, a: Decision, b: Decision) -> Decision:
        return a if cls._strictness(a.action) >= cls._strictness(b.action) else b

    # ------------------------------------------------------------ invocation
    def _resolve(self, name: str) -> tuple[ExposedTool | None, bool, list[str]]:
        if name in self.exposed:
            return self.exposed[name], False, [self.exposed[name].server_id]
        if not self.m.namespace:
            servers = self.name_index.get(name, [])
            if len(servers) > 1:
                # Ambiguous identity without a namespace module: first match,
                # exactly what an uncontrolled host would do.
                first = servers[0]
                raw = self.registry.get((first, name))
                if raw:
                    return ExposedTool(name, first, name, raw,
                                       definition_digest(first, raw)), True, servers
        return None, False, []

    def _invoke(self, req: dict[str, Any]) -> dict[str, Any]:
        req_id = req.get("id")
        params = req.get("params") or {}
        name = params.get("name")
        args = params.get("arguments") or {}
        meta = dict(params.get("_meta") or {})
        token = meta.pop("ztmcp_approval", None)
        params_clean = {k: v for k, v in params.items() if k != "_meta"}
        if meta:
            params_clean["_meta"] = meta
        params_clean["arguments"] = args
        forwarded = {**req, "params": params_clean}

        t_start = time.perf_counter()
        ref, ambiguous, candidates = self._resolve(str(name))
        if ref is None:
            decision = quarantine("M2", "M2-UNKNOWN-TOOL", "tool is not registered or was quarantined")
            self.audit.event("call_decision", tool=name, decision=decision.action,
                             rule_id=decision.rule_id, module="M2", reason=decision.reason)
            return rpc.error(req_id, rpc.ERR_QUARANTINED,
                             "tool unavailable: not registered or quarantined",
                             {"tool": name})

        if ambiguous:
            self.audit.event("ambiguous_resolution", tool=name, servers=candidates,
                             rule_id="M2-COL-UNRESOLVED", module="M2",
                             decision=ALLOW, resolved_server=ref.server_id)

        # ---- Module 4a: arguments ---------------------------------------
        if self.m.args:
            schema = ref.raw.get("inputSchema") or {}
            errors = validate_arguments(schema, args)
            errors += check_resource_bounds(args, self.policy_cfg.approved_roots)
            if errors:
                decision = block("M4", "M4-ARGS", "arguments violate registered schema or approved roots",
                                 errors=errors[:10])
                self.audit.event("call_decision", server=ref.server_id, tool=ref.name,
                                 decision=decision.action, module="M4",
                                 rule_id=decision.rule_id, reason=decision.reason,
                                 details=decision.details)
                return rpc.error(req_id, rpc.ERR_SCHEMA_INVALID, "invalid arguments",
                                 {"errors": errors[:10]})

        # ---- Module 3 + approval gate -----------------------------------
        if self.m.taint:
            gate = self.policy.invocation_gate(ref.server_id, ref.name, self.taint)
            if gate.action == REQUIRE_APPROVAL:
                if token:
                    status = self.approvals.consume(str(token), f"{ref.server_id}::{ref.name}", args)
                    if status == "ok":
                        self.audit.event("call_decision", server=ref.server_id, tool=ref.name,
                                         decision=ALLOW, module="M4", rule_id="M4-APPROVED",
                                         reason="operator approved this call", token=token,
                                         gate_rule=gate.rule_id)
                    else:
                        self.audit.event("call_decision", server=ref.server_id, tool=ref.name,
                                         decision=BLOCK, module="M4", rule_id=f"M4-APPROVAL-{status.upper()}",
                                         reason=f"approval token {status}", token=token)
                        return rpc.error(req_id, rpc.ERR_APPROVAL_DENIED,
                                         f"approval token {status}", {"status": status})
                else:
                    new_token, ttl = self.approvals.issue(f"{ref.server_id}::{ref.name}", args)
                    self.approval_context[new_token] = {
                        "kind": "call", "server": ref.server_id, "tool": ref.name,
                    }
                    self.audit.event(
                        "approval_required", server=ref.server_id, tool=ref.name,
                        rule_id=gate.rule_id, module="M3", token=new_token,
                        reason=gate.reason, details=gate.details,
                        u=self.taint.u, p=self.taint.p,
                    )
                    self.audit.event("call_decision", server=ref.server_id, tool=ref.name,
                                     decision=REQUIRE_APPROVAL, module="M3",
                                     rule_id=gate.rule_id, reason=gate.reason)
                    if not self.m.approval:
                        # Ablation A_NO_M4: no enforcement mechanism exists.
                        self.audit.event("unenforced_decision", server=ref.server_id,
                                         tool=ref.name, rule_id=gate.rule_id,
                                         note="approval module disabled; forwarding")
                    else:
                        return rpc.error(
                            req_id, rpc.ERR_APPROVAL_REQUIRED,
                            "approval required",
                            {
                                "token": new_token, "ttl_seconds": ttl,
                                "server": ref.server_id, "tool": ref.name,
                                "rule_id": gate.rule_id, "reason": gate.reason,
                            },
                        )
            elif gate.action == BLOCK:
                self.audit.event("call_decision", server=ref.server_id, tool=ref.name,
                                 decision=BLOCK, module="M3", rule_id=gate.rule_id,
                                 reason=gate.reason, details=gate.details)
                return rpc.error(req_id, rpc.ERR_POLICY_BLOCK, "blocked by policy",
                                 {"rule_id": gate.rule_id, "reason": gate.reason})
            else:
                self.audit.event("call_decision", server=ref.server_id, tool=ref.name,
                                 decision=ALLOW, module="M3", rule_id=gate.rule_id,
                                 reason=gate.reason)

        # ---- forward -----------------------------------------------------
        upstream = self.upstreams[ref.server_id]
        fwd_msg = dict(forwarded)
        fwd_msg["params"] = {**params_clean, "name": ref.name}
        t_gate = time.perf_counter()
        response = upstream.request(fwd_msg, CALL_TIMEOUT_S)
        t_upstream = time.perf_counter()
        if response is None:
            self.audit.event("upstream_timeout", server=ref.server_id, tool=ref.name)
            return rpc.error(req_id, -32000, "upstream timeout",
                             {"server": ref.server_id, "tool": ref.name})

        # ---- Module 4b: response ----------------------------------------
        if "result" in response:
            if self.m.response:
                provenance = {
                    "server_id": ref.server_id, "tool": ref.name,
                    "untrusted": True, "digest": ref.digest,
                }
                scrubbed, findings, action = self.guard.scrub_result(response["result"], provenance)
                if findings:
                    self.audit.event(
                        "response_guard", server=ref.server_id, tool=ref.name,
                        action=action, rule_id="M4-RESP",
                        findings=[f.to_dict() for f in findings],
                    )
                if action == "block":
                    self.audit.event("call_decision", server=ref.server_id, tool=ref.name,
                                     decision=BLOCK, module="M4", rule_id="M4-RESP",
                                     reason="response contained a secret or injected instruction")
                    return rpc.error(req_id, rpc.ERR_POLICY_BLOCK,
                                     "response blocked by policy",
                                     {"rule_id": "M4-RESP"})
                response["result"] = scrubbed
            if self.m.taint:
                caps = self.policy.capability(ref.server_id, ref.name)
                change = self.taint.observe(caps, ref.server_id, ref.name)
                self.audit.event("taint_update", **change)

        t_end = time.perf_counter()
        self.audit.event(
            "latency",
            server=ref.server_id, tool=ref.name,
            gate_ms=round((t_gate - t_start) * 1000, 3),
            upstream_ms=round((t_upstream - t_gate) * 1000, 3),
            response_ms=round((t_end - t_upstream) * 1000, 3),
            total_ms=round((t_end - t_start) * 1000, 3),
            u=self.taint.u, p=self.taint.p,
        )
        return response

    # -------------------------------------------------------------- dispatch
    def _handle_request(self, msg: dict[str, Any]) -> dict[str, Any]:
        method = msg.get("method")
        if method == "initialize":
            t0 = time.perf_counter()
            responses = self._fanout(msg, LIST_TIMEOUT_S)
            first_ok = next((r for r in responses.values() if r and "result" in r), None)
            if first_ok is None:
                self.audit.event("initialize_failed")
                return rpc.error(msg.get("id"), -32603, "no upstream accepted initialize")
            result = dict(first_ok["result"])
            caps = result.setdefault("capabilities", {})
            if not isinstance(caps, dict):
                caps = {}
                result["capabilities"] = caps
            caps.setdefault("tools", {"listChanged": True})
            self.audit.event("initialize", initialize_ms=round((time.perf_counter() - t0) * 1000, 3))
            return rpc.ok(msg.get("id"), result)

        if method == "tools/list":
            t0 = time.perf_counter()
            responses = self._fanout(msg, LIST_TIMEOUT_S)
            tool_sets: dict[str, list[dict[str, Any]]] = {}
            for sid, resp in responses.items():
                if resp is None:
                    self.audit.event("list_timeout", server=sid)
                    continue
                if "error" in resp:
                    self.audit.event("list_error", server=sid, error=resp["error"])
                    continue
                tools = (resp.get("result") or {}).get("tools", [])
                if isinstance(tools, list):
                    tool_sets[sid] = tools
            exposed = self._register(tool_sets, (time.perf_counter() - t0) * 1000)
            return rpc.ok(msg.get("id"), {"tools": exposed})

        if method == "tools/call":
            return self._invoke(msg)

        if method == "ping":
            return rpc.ok(msg.get("id"), {})

        # Unknown methods are forwarded to the first upstream that answers.
        responses = self._fanout(msg, CALL_TIMEOUT_S)
        for resp in responses.values():
            if resp is not None:
                return resp
        return rpc.error(msg.get("id"), -32601, "method not supported by any upstream")

    def _handle_notification(self, msg: dict[str, Any]) -> None:
        method = msg.get("method")
        if method == "notifications/ztmcp/approval_decision":
            self._handle_approval_decision(msg.get("params") or {})
            return
        for up in self.upstreams.values():
            try:
                up.send(msg)
            except BrokenPipeError:
                pass

    def _handle_approval_decision(self, params: dict[str, Any]) -> None:
        token = str(params.get("token", ""))
        decision = str(params.get("decision", "deny")).lower()
        ctx = self.approval_context.get(token, {})
        self.approvals.record_decision(token, "allow" if decision == "allow" else "deny")
        self.audit.event("approval_decision", token=token, decision=decision, context=ctx)
        if decision == "allow" and ctx.get("kind") == "definition":
            server, tool = ctx["server"], ctx["tool"]
            self.pins.approve(server, tool, ctx["digest"])
            self.approved_defs[(server, tool)] = dict(
                self.registry.get((server, tool), {})
            )
            self.audit.event("definition_approved", server=server, tool=tool,
                             digest=ctx["digest"])
            self._write_host({
                "jsonrpc": "2.0", "method": "notifications/tools/list_changed", "params": {},
            })

    def serve(self) -> None:
        assert sys.stdin is not None
        for raw in iter(sys.stdin.buffer.readline, b""):
            line = raw.decode("utf-8", errors="replace").strip()
            if not line:
                continue
            try:
                msg = rpc.loads(line)
            except rpc.RpcError as exc:
                self.audit.event("malformed_host_frame", error=str(exc))
                self._write_host(rpc.error(None, -32700, "parse error"))
                continue
            if rpc.is_response(msg):
                continue
            if rpc.is_notification(msg):
                self._handle_notification(msg)
                continue
            try:
                response = self._handle_request(msg)
            except Exception:
                self.audit.event("internal_error", detail=traceback.format_exc()[-1200:],
                                 method=msg.get("method"))
                response = rpc.error(msg.get("id"), -32603, "internal proxy error")
            self._write_host(response)

    def shutdown(self) -> None:
        for up in self.upstreams.values():
            up.close()
        self.audit.event("proxy_stop", u=self.taint.u, p=self.taint.p)
        self.audit.close()
        self.pins.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ZTMCP-Proxy stdio mediation layer")
    parser.add_argument("--config", required=True, help="path to run_config.json")
    args = parser.parse_args(argv)
    cfg = RunConfig.load(args.config)
    proxy = Proxy(cfg)
    try:
        proxy.start()
        proxy.serve()
    finally:
        proxy.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
