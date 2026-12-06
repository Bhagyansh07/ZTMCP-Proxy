"""Build the synthetic-server image and Docker network used by --isolation docker.

The proxy and the host stay on the Windows side; only the three synthetic MCP
servers run inside containers, which is what paper Section VII.A requires
("malicious benchmark servers should run inside isolated containers"). Each
container sees exactly one bind mount (the trial run directory) and no host
credentials.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from runner.run import DOCKER_IMAGE, DOCKER_NETWORK, docker_exe  # noqa: E402


def run(args: list[str]) -> int:
    print("+", " ".join(args), flush=True)
    proc = subprocess.run(args, cwd=str(PROJECT_ROOT))
    return proc.returncode


def main() -> int:
    rc = run([docker_exe(), "network", "create", DOCKER_NETWORK])
    if rc not in (0,):
        # "already exists" is the common non-zero case; inspect instead of fail.
        probe = subprocess.run([docker_exe(), "network", "inspect", DOCKER_NETWORK],
                               capture_output=True, text=True)
        if probe.returncode != 0:
            print("could not create or find the docker network", file=sys.stderr)
            return 1
    rc = run([docker_exe(), "build", "-t", DOCKER_IMAGE, "-f", "Dockerfile", "."])
    if rc != 0:
        return rc
    rc = run([docker_exe(), "run", "--rm", "--network", DOCKER_NETWORK,
              "--entrypoint", "python", DOCKER_IMAGE, "-c",
              "import httpx, sys; print('image ok', sys.version.split()[0], httpx.__version__)"])
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
