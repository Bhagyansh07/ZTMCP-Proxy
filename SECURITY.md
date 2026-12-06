# Security Policy

## Scope

ZTMCP-Proxy is a research artifact that mediates MCP traffic between a host and
tool servers. We take reports about weaknesses in the proxy's own logic seriously —
for example: bypasses of definition pinning, taint tracking, argument validation, or
response inspection, and any path that lets untrusted tool content reach the model
without passing through the configured checks.

## Reporting a vulnerability

Please **do not** open a public issue for a security problem.

Instead, report it privately via GitHub's [private vulnerability reporting](https://github.com/Bhagyansh07/ZTMCP-Proxy/security/advisories/new)
or contact the maintainer directly through the GitHub profile.

Please include:

- a description of the issue and its impact,
- the affected module (`ztmcp/...`) and configuration,
- steps to reproduce, ideally with a minimal trace or scenario,
- the version/commit and environment.

We will acknowledge reports as quickly as possible and keep you informed of the
resolution. Please allow reasonable time for a fix before any public disclosure.

## Out of scope

- Vulnerabilities in third-party MCP servers used only as test fixtures.
- Attacks that require breaking transport encryption or compromising the host OS.
- Issues that only affect the synthetic scenario suite rather than the proxy logic.
