# Contributing to ZTMCP-Proxy

Thanks for your interest. This project is a research artifact, and contributions that
improve correctness, reproducibility, or documentation are especially welcome.

## Development setup

```bash
git clone https://github.com/Bhagyansh07/ZTMCP-Proxy.git
cd ZTMCP-Proxy
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Before you open a pull request

1. Run the unit tests and make sure they pass:

   ```bash
   pytest -q --ignore=tests/test_integration.py
   ```

2. Keep changes focused. One logical change per pull request.
3. Do not commit generated caches (`__pycache__`, `.pytest_cache`) or real credentials.
4. If you change behaviour of a security module, add or update a unit test in `tests/`.
5. If you change metrics or aggregation logic, note it in the description — the reported
   numbers must remain reproducible from `results/final/`.

## Commit messages

Use short, imperative subject lines, for example:

- `fix(pinning): reject digest mismatch before dispatch`
- `docs(readme): clarify APR definition`
- `test(taint): cover reset on new session`

## Reporting bugs

Open an issue with the steps to reproduce, the expected and actual behaviour, and the
versions from `results/final/manifest.json` where relevant. For security issues, follow
[`SECURITY.md`](SECURITY.md) instead of opening a public issue.

## Code of conduct

By participating you agree to follow [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).
