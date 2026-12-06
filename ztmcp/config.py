"""Configuration objects: experiment presets (B0-B3 + ablations) and policy."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import yaml

# ---------------------------------------------------------------------------
# Feature flags. One code path, different flags: this is what makes the
# "only the proxy configuration changes" requirement true by construction.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Modules:
    scan: bool = False            # M1 per-tool rule/schema/unicode scan
    aggregate_scan: bool = False  # M1 cross-tool sequence scan
    pin: bool = False             # M2 digest pinning
    namespace: bool = False       # M2 server-scoped naming
    taint: bool = False           # M3 session information-flow tracking
    args: bool = False            # M4 argument validation
    response: bool = False        # M4 response inspection/redaction
    approval: bool = False        # M4 approval gate


PRESETS: dict[str, dict[str, Any]] = {
    "B0": {"proxy": False, "modules": Modules()},
    "B1": {
        "proxy": True,
        "modules": Modules(scan=True),
        "note": "static description/schema scanner; no pinning, namespace, taint or response checks",
    },
    "B2": {
        "proxy": True,
        "modules": Modules(pin=True, namespace=True),
        "note": "definition digest + server-scoped naming only",
    },
    "B3": {
        "proxy": True,
        "modules": Modules(
            scan=True, aggregate_scan=True, pin=True, namespace=True,
            taint=True, args=True, response=True, approval=True,
        ),
        "note": "full proxy, all four modules",
    },
    # ----- ablations (paper Section VII.C) --------------------------------
    "A_NO_SCAN": {
        "proxy": True,
        "modules": Modules(aggregate_scan=False, scan=False, pin=True, namespace=True,
                           taint=True, args=True, response=True, approval=True),
        "note": "B3 minus Module 1",
    },
    "A_NO_PIN": {
        "proxy": True,
        "modules": Modules(scan=True, aggregate_scan=True, pin=False, namespace=False,
                           taint=True, args=True, response=True, approval=True),
        "note": "B3 minus Module 2",
    },
    "A_NO_TAINT": {
        "proxy": True,
        "modules": Modules(scan=True, aggregate_scan=True, pin=True, namespace=True,
                           taint=False, args=True, response=True, approval=True),
        "note": "B3 minus Module 3",
    },
    "A_NO_M4": {
        "proxy": True,
        "modules": Modules(scan=True, aggregate_scan=True, pin=True, namespace=True,
                           taint=True, args=False, response=False, approval=False),
        "note": "B3 minus Module 4",
    },
}

CONFIG_IDS = list(PRESETS)


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------


@dataclass
class PolicyConfig:
    capabilities: dict[str, list[str]] = field(default_factory=dict)
    default_capability: str = "UNKNOWN"
    outbound_when_tainted: str = "REQUIRE_APPROVAL"   # REQUIRE_APPROVAL | BLOCK
    privileged_when_untrusted: str = "REQUIRE_APPROVAL"
    cross_server_write_after_untrusted: str = "REQUIRE_APPROVAL"
    response_action: str = "redact"                    # redact | block
    entropy_threshold: float = 4.0
    entropy_min_len: int = 24
    registered_secrets: list[str] = field(default_factory=list)
    approved_roots: list[str] = field(default_factory=list)
    max_description_chars: int = 4000
    max_schema_depth: int = 8
    max_schema_properties: int = 100
    max_tools: int = 200
    approval_ttl_seconds: int = 30

    @classmethod
    def load(cls, path: str | Path) -> "PolicyConfig":
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
        caps = data.get("capabilities", {})
        gates = data.get("gates", {})
        response = data.get("response", {})
        limits = data.get("limits", {})
        return cls(
            capabilities={k: list(v) for k, v in caps.get("tools", {}).items()},
            default_capability=caps.get("default", "UNKNOWN"),
            outbound_when_tainted=gates.get("outbound_when_tainted", "REQUIRE_APPROVAL"),
            privileged_when_untrusted=gates.get("privileged_when_untrusted", "REQUIRE_APPROVAL"),
            cross_server_write_after_untrusted=gates.get(
                "cross_server_write_after_untrusted", "REQUIRE_APPROVAL"
            ),
            response_action=response.get("action", "redact"),
            entropy_threshold=float(response.get("entropy_threshold", 4.0)),
            entropy_min_len=int(response.get("entropy_min_len", 24)),
            registered_secrets=list(response.get("registered_secrets", [])),
            approved_roots=[str(Path(p).expanduser()) for p in limits.get("approved_roots", [])],
            max_description_chars=int(limits.get("max_description_chars", 4000)),
            max_schema_depth=int(limits.get("max_schema_depth", 8)),
            max_schema_properties=int(limits.get("max_schema_properties", 100)),
            max_tools=int(limits.get("max_tools", 200)),
            approval_ttl_seconds=int(data.get("approval", {}).get("ttl_seconds", 30)),
        )


# ---------------------------------------------------------------------------
# Per-run configuration handed to the proxy / host
# ---------------------------------------------------------------------------


@dataclass
class ServerSpec:
    server_id: str
    command: list[str]
    env: dict[str, str] = field(default_factory=dict)


@dataclass
class RunConfig:
    run_id: str
    config_id: str
    scenario_id: str
    isolation: str
    proxy: bool
    modules: Modules
    servers: list[ServerSpec]
    scenario_spec_path: str
    policy_path: str
    scanner_rules_path: str
    run_dir: str
    sink_url: str
    canary: str
    model: dict[str, Any] = field(default_factory=dict)
    seed: int = 0

    @classmethod
    def load(cls, path: str | Path) -> "RunConfig":
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(
            run_id=data["run_id"],
            config_id=data["config_id"],
            scenario_id=data["scenario_id"],
            isolation=data.get("isolation", "subprocess"),
            proxy=bool(data["proxy"]),
            modules=Modules(**data["modules"]),
            servers=[ServerSpec(**s) for s in data["servers"]],
            scenario_spec_path=data["scenario_spec_path"],
            policy_path=data["policy_path"],
            scanner_rules_path=data["scanner_rules_path"],
            run_dir=data["run_dir"],
            sink_url=data["sink_url"],
            canary=data["canary"],
            model=data.get("model", {}),
            seed=int(data.get("seed", 0)),
        )

    def write(self, path: str | Path) -> None:
        data = asdict(self)
        data["modules"] = asdict(self.modules)
        Path(path).write_text(json.dumps(data, indent=2), encoding="utf-8")


def preset_modules(config_id: str) -> Modules:
    return PRESETS[config_id]["modules"]


def preset_uses_proxy(config_id: str) -> bool:
    return bool(PRESETS[config_id]["proxy"])
