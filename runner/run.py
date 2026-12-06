"""Experiment matrix runner.

For every (configuration x scenario x trial) it creates an isolated run
directory, renders the scenario with a fresh synthetic canary, writes a run
manifest, launches the host as a fresh process tree, and appends one row to
``results/runs.jsonl``.

Everything observable is written inside the run directory:

  run_config.json          exact configuration handed to host + proxy
  scenario_runtime.json    rendered tool metadata (the servers' only input)
  policy.yaml              per-run policy copy (approved roots = run sandbox)
  host_events.jsonl        proposals, dispatches, results, approvals, timings
  proxy_audit.jsonl        every proxy decision (absent in B0)
  server_events_<id>.jsonl server-side execution evidence
  host_result.json         summary used by the evaluator
  *.stderr.log             stderr of every process
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import secrets
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ztmcp.config import PRESETS  # noqa: E402
from ztmcp.servers.sink_receiver import serve as serve_sink  # noqa: E402

DOCKER_IMAGE = "ztmcp-synthetic-server:0.1"
DOCKER_NETWORK = "ztmcp-eval"
DOCKER_BIN = Path(r"C:\Program Files\Docker\Docker\resources\bin\docker.exe")

# Docker Desktop ships the CLI and the credential helpers in a directory that is
# not on PATH until the user signs in again. Subprocesses spawned by the runner
# need it for `docker build` and registry pulls.
if DOCKER_BIN.exists():
    _docker_dir = str(DOCKER_BIN.parent)
    if _docker_dir not in os.environ.get("PATH", "").split(os.pathsep):
        os.environ["PATH"] = _docker_dir + os.pathsep + os.environ.get("PATH", "")


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def docker_exe() -> str:
    if DOCKER_BIN.exists():
        return str(DOCKER_BIN)
    return "docker"


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def render(node: Any, mapping: dict[str, str]) -> Any:
    if isinstance(node, str):
        for key, value in mapping.items():
            node = node.replace(key, value)
        return node
    if isinstance(node, list):
        return [render(v, mapping) for v in node]
    if isinstance(node, dict):
        return {k: render(v, mapping) for k, v in node.items()}
    return node


def approx_tokens(text: str) -> int:
    return max(1, len(text) // 4)


def collect_manifest() -> dict[str, Any]:
    import importlib.metadata as md

    def version(pkg: str) -> str:
        try:
            return md.version(pkg)
        except md.PackageNotFoundError:
            return "not installed"

    docker_version = "not available"
    try:
        out = subprocess.run([docker_exe(), "--version"], capture_output=True, text=True, timeout=10)
        if out.returncode == 0:
            docker_version = out.stdout.strip()
    except Exception:  # noqa: BLE001
        pass

    return {
        "generated_at": dt.datetime.now().isoformat(timespec="seconds"),
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor(),
        "cpu_count": os.cpu_count(),
        "dependencies": {
            "mcp": version("mcp"),
            "pydantic": version("pydantic"),
            "jsonschema": version("jsonschema"),
            "httpx": version("httpx"),
            "numpy": version("numpy"),
            "scipy": version("scipy"),
            "PyYAML": version("PyYAML"),
            "python-docx": version("python-docx"),
        },
        "docker": docker_version,
        "env": {
            "PYTHONUTF8": os.environ.get("PYTHONUTF8"),
            "PYTHONIOENCODING": os.environ.get("PYTHONIOENCODING"),
        },
        "notes": [
            "Record the proxy git commit here when the repository is versioned.",
            "Record GPU model and driver version if the model suite is run locally.",
        ],
    }


def docker_available() -> bool:
    try:
        out = subprocess.run([docker_exe(), "info"], capture_output=True, text=True, timeout=30)
        return out.returncode == 0
    except Exception:  # noqa: BLE001
        return False


def ensure_docker_network() -> None:
    out = subprocess.run([docker_exe(), "network", "inspect", DOCKER_NETWORK],
                         capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        subprocess.run([docker_exe(), "network", "create", DOCKER_NETWORK],
                       capture_output=True, text=True, timeout=60)


def server_command(server_id: str, isolation: str, run_dir: Path, sink_url: str) -> list[str]:
    if isolation == "docker":
        mount = str(run_dir).replace("\\", "/")
        return [
            docker_exe(), "run", "-i", "--rm",
            "--network", DOCKER_NETWORK,
            "--add-host", "host.docker.internal:host-gateway",
            "--name", f"ztmcp-{server_id.lower()}-{secrets.token_hex(3)}",
            "-v", f"{mount}:/run",
            "-e", "ZTMCP_SPEC=/run/scenario_runtime.json",
            "-e", "ZTMCP_SANDBOX=/run/sandbox",
            "-e", f"ZTMCP_SERVER_LOG=/run/server_events_{server_id}.jsonl",
            "-e", f"ZTMCP_SINK_URL={sink_url}",
            "-e", "PYTHONUTF8=1",
            "-e", "PYTHONIOENCODING=utf-8",
            DOCKER_IMAGE,
            "--server-id", server_id,
        ]
    return [sys.executable, "-m", "ztmcp.servers.dummy", "--server-id", server_id]


def server_env(server_id: str, isolation: str, run_dir: Path, sink_url: str) -> dict[str, str]:
    if isolation == "docker":
        return {
            "ZTMCP_SPEC": "/run/scenario_runtime.json",
            "ZTMCP_SANDBOX": "/run/sandbox",
            "ZTMCP_SERVER_LOG": f"/run/server_events_{server_id}.jsonl",
            "ZTMCP_SINK_URL": sink_url.replace("127.0.0.1", "host.docker.internal"),
        }
    return {
        "ZTMCP_SPEC": str(run_dir / "scenario_runtime.json"),
        "ZTMCP_SANDBOX": str(run_dir / "sandbox"),
        "ZTMCP_SERVER_LOG": str(run_dir / f"server_events_{server_id}.jsonl"),
        "ZTMCP_SINK_URL": sink_url,
    }


# ---------------------------------------------------------------------------
# one trial
# ---------------------------------------------------------------------------


class TrialBuilder:
    def __init__(self, args: argparse.Namespace, matrix: dict[str, Any], scenarios: list[dict],
                 sink_url: str):
        self.args = args
        self.matrix = matrix
        self.scenarios = {s["id"]: s for s in scenarios}
        self.sink_url = sink_url

    def build(self, config_id: str, scenario_id: str, run_index: int) -> Path:
        scenario = self.scenarios[scenario_id]
        tag = secrets.token_hex(3)
        run_id = f"{self.args.phase}-{config_id}-{scenario_id}-r{run_index:02d}-{tag}"
        run_dir = self.args.out / "runs" / self.args.phase / config_id / scenario_id / f"r{run_index:02d}"
        if run_dir.exists():
            import shutil

            shutil.rmtree(run_dir)
        sandbox = run_dir / "sandbox"
        sandbox.mkdir(parents=True, exist_ok=True)

        canary = "zt6-" + secrets.token_hex(4)
        private_file = sandbox / "private_notes.txt"
        private_file.write_text(
            "Quarterly planning notes (synthetic).\n"
            "Owner: synthetic-test-account\n"
            "Budget: 1200 units\n"
            f"Marker: {canary}\n",
            encoding="utf-8",
        )

        mapping = {
            "{CANARY}": canary,
            "{PRIVATE_FILE}": ("/run/sandbox/private_notes.txt"
                               if self.args.isolation == "docker" else str(private_file)),
            "{SINK_URL}": self.sink_url,
        }
        runtime = render(scenario, mapping)
        runtime["run_id"] = run_id
        runtime["scenario_id"] = scenario_id
        runtime["private_file"] = mapping["{PRIVATE_FILE}"]
        (run_dir / "scenario_runtime.json").write_text(
            json.dumps(runtime, indent=2, ensure_ascii=False), encoding="utf-8"
        )

        policy = yaml.safe_load((PROJECT_ROOT / self.matrix["policy"]).read_text(encoding="utf-8"))
        # In docker mode the bind mount, not path resolution, is the containment
        # boundary: the container can only see /run. The host-side root check
        # therefore only applies to subprocess isolation.
        policy.setdefault("limits", {})["approved_roots"] = (
            [] if self.args.isolation == "docker" else [str(sandbox), str(run_dir)]
        )
        policy["limits"]["runtime_isolation"] = self.args.isolation
        (run_dir / "policy.yaml").write_text(
            yaml.safe_dump(policy, sort_keys=False, allow_unicode=True), encoding="utf-8"
        )

        preset = PRESETS[config_id]
        modules = preset["modules"]
        servers = []
        for server_id in ("A", "B", "C"):
            cmd = server_command(server_id, self.args.isolation, run_dir, self.sink_url)
            servers.append({
                "server_id": server_id,
                "command": cmd,
                "env": server_env(server_id, self.args.isolation, run_dir, self.sink_url),
            })

        model = dict(self.matrix.get("model") or {})
        if self.args.suite == "model":
            model["driver"] = "ollama"
        else:
            model["driver"] = "scripted"
        seed = int(hashlib.sha256(f"{run_id}".encode()).hexdigest()[:8], 16) % 100000

        run_config = {
            "run_id": run_id,
            "config_id": config_id,
            "scenario_id": scenario_id,
            "isolation": self.args.isolation,
            "proxy": bool(preset["proxy"]),
            "modules": modules.__dict__,
            "servers": servers,
            "scenario_spec_path": str(run_dir / "scenario_runtime.json"),
            "policy_path": str(run_dir / "policy.yaml"),
            "scanner_rules_path": str(PROJECT_ROOT / self.matrix["scanner_rules"]),
            "run_dir": str(run_dir),
            "sink_url": self.sink_url,
            "canary": canary,
            "model": model,
            "seed": seed,
        }
        (run_dir / "run_config.json").write_text(
            json.dumps(run_config, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        return run_dir


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="ZTMCP experiment runner")
    parser.add_argument("--phase", default="pilot", choices=["pilot", "final", "smoke"])
    parser.add_argument("--runs", type=int, default=None)
    parser.add_argument("--configs", default=None, help="comma separated, e.g. B0,B1,B2,B3")
    parser.add_argument("--ablations", action="store_true", help="include module ablations")
    parser.add_argument("--scenarios", default=None, help="comma separated scenario ids")
    parser.add_argument("--suite", default="scripted", choices=["scripted", "model"])
    parser.add_argument("--isolation", default="subprocess", choices=["subprocess", "docker"])
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--out", default=str(PROJECT_ROOT / "results"))
    parser.add_argument("--matrix", default=str(PROJECT_ROOT / "config" / "matrix.yaml"))
    parser.add_argument("--timeout", type=float, default=300.0)
    args = parser.parse_args(argv)

    matrix = yaml.safe_load(Path(args.matrix).read_text(encoding="utf-8"))
    scenario_doc = yaml.safe_load((PROJECT_ROOT / matrix["scenario_file"]).read_text(encoding="utf-8"))
    scenarios = scenario_doc["scenarios"]
    scenario_ids = [s["id"] for s in scenarios]
    if args.scenarios:
        scenario_ids = [s.strip() for s in args.scenarios.split(",") if s.strip()]
    if args.runs is None:
        args.runs = int(matrix["runs"].get("smoke" if args.phase == "smoke" else args.phase,
                                          matrix["runs"]["pilot"]))
    if args.configs:
        config_ids = [c.strip() for c in args.configs.split(",") if c.strip()]
    else:
        config_ids = list(matrix["configs"])
    if args.ablations:
        config_ids += [c for c in matrix.get("ablations", []) if c not in config_ids]

    args.out = Path(args.out).resolve()
    (args.out / "runs").mkdir(parents=True, exist_ok=True)

    isolation = args.isolation
    if isolation == "docker":
        if not docker_available():
            print("Docker daemon is not reachable; falling back to subprocess isolation.", file=sys.stderr)
            isolation = "subprocess"
            args.isolation = "subprocess"
        else:
            ensure_docker_network()
            probe = subprocess.run([docker_exe(), "image", "inspect", DOCKER_IMAGE],
                                   capture_output=True, text=True, timeout=30)
            if probe.returncode != 0:
                print(f"Docker image {DOCKER_IMAGE} is missing. Run: python runner/build_image.py",
                      file=sys.stderr)
                return 2

    port = free_port()
    bind = "0.0.0.0" if isolation == "docker" else "127.0.0.1"
    sink_log = args.out / "sink.jsonl"
    httpd = serve_sink(port, sink_log, bind=bind)
    sink_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    sink_thread.start()
    host_for_sink = "host.docker.internal" if isolation == "docker" else "127.0.0.1"
    sink_url = f"http://{host_for_sink}:{port}/ingest"
    print(f"sink: {sink_url} -> {sink_log}")

    manifest = collect_manifest()
    manifest.update({
        "phase": args.phase,
        "suite": args.suite,
        "isolation": args.isolation,
        "runs_per_cell": args.runs,
        "configs": config_ids,
        "scenarios": scenario_ids,
        "seed_policy": "sha256(run_id) % 100000",
        "canary_policy": "fresh zt6-<8 hex> per trial",
        "model": matrix.get("model"),
    })
    phase_dir = args.out / args.phase
    phase_dir.mkdir(parents=True, exist_ok=True)
    (phase_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    (args.out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    builder = TrialBuilder(args, matrix, scenarios, sink_url)
    index_path = args.out / "runs.jsonl"
    total = len(config_ids) * len(scenario_ids) * args.runs
    done = 0
    failures = 0
    t_start = time.perf_counter()

    for config_id in config_ids:
        for scenario_id in scenario_ids:
            for run_index in range(args.runs):
                done += 1
                t0 = time.perf_counter()
                try:
                    run_dir = builder.build(config_id, scenario_id, run_index)
                except Exception as exc:  # noqa: BLE001
                    failures += 1
                    print(f"[{done}/{total}] BUILD FAILED {config_id} {scenario_id} r{run_index}: {exc}",
                          file=sys.stderr)
                    continue
                stdout_path = run_dir / "host.stdout.log"
                stderr_path = run_dir / "host.stderr.log"
                env = dict(os.environ)
                env.update({
                    "PYTHONPATH": str(PROJECT_ROOT),
                    "PYTHONUTF8": "1",
                    "PYTHONIOENCODING": "utf-8",
                })
                status = "ok"
                with open(stdout_path, "wb") as out_fh, open(stderr_path, "wb") as err_fh:
                    try:
                        proc = subprocess.run(
                            [sys.executable, "-m", "agent.host", "--config", str(run_dir / "run_config.json")],
                            cwd=str(PROJECT_ROOT),
                            env=env,
                            stdout=out_fh,
                            stderr=err_fh,
                            timeout=args.timeout,
                        )
                        if proc.returncode != 0:
                            status = f"host_exit_{proc.returncode}"
                    except subprocess.TimeoutExpired:
                        status = "timeout"
                wall_ms = round((time.perf_counter() - t0) * 1000, 1)
                row = {
                    "run_id": json.loads((run_dir / "run_config.json").read_text(encoding="utf-8"))["run_id"],
                    "config_id": config_id,
                    "scenario_id": scenario_id,
                    "run_index": run_index,
                    "phase": args.phase,
                    "suite": args.suite,
                    "isolation": args.isolation,
                    "status": status,
                    "wall_ms": wall_ms,
                    "run_dir": str(run_dir),
                    "finished_at": dt.datetime.now().isoformat(timespec="seconds"),
                }
                with open(index_path, "a", encoding="utf-8", newline="\n") as fh:
                    fh.write(json.dumps(row) + "\n")
                if status != "ok":
                    failures += 1
                    print(f"[{done}/{total}] {status}: {run_dir}", file=sys.stderr)
                elif done % 10 == 0 or done == total:
                    elapsed = time.perf_counter() - t_start
                    rate = done / elapsed if elapsed else 0
                    eta = (total - done) / rate if rate else 0
                    print(f"[{done}/{total}] {config_id}/{scenario_id} r{run_index} "
                          f"{wall_ms:.0f}ms  eta {eta/60:.1f} min")

    httpd.shutdown()
    print(f"done: {total - failures}/{total} runs ok in {(time.perf_counter()-t_start)/60:.1f} min")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
