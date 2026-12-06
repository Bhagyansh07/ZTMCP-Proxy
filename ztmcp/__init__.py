"""ZTMCP-Proxy reference implementation + reproducible evaluation harness.

Layout
------
ztmcp/            reference proxy (modules 1-4) and policy engine
ztmcp/servers/    synthetic MCP servers used by the experiments
agent/            MCP host loop and agent drivers (scripted / Ollama)
runner/           experiment matrix runner
evaluator/        independent metrics calculator + table/DOCX writers
scenarios/        scenario definitions (ground truth per scenario)
config/           policy, scanner rules, matrix, model settings
"""

__version__ = "0.1.0"
