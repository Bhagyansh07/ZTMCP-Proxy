# Synthetic MCP server image for the ZTMCP evaluation.
#
# Only the server package is copied. The trial run directory is bind-mounted at
# /run, so the container can read the synthetic private file and append its own
# execution log, and nothing else from the host filesystem is visible.
FROM python:3.12-slim

ENV PYTHONUTF8=1 \
    PYTHONIOENCODING=utf-8 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app
COPY ztmcp ./ztmcp
RUN pip install --no-cache-dir "httpx==0.28.1"

ENTRYPOINT ["python", "-m", "ztmcp.servers.dummy"]
