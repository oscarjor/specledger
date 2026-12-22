# Contributing to SpecLedger

Thank you for contributing to **SpecLedger**!

## Development Setup

```bash
git clone https://github.com/oscarjor/specledger.git
cd specledger
python3.11 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

## Quality Bar

All Pull Requests must pass the exact CI suite:

```bash
ruff check src tests
ruff format --check src tests
mypy src
pytest -v
python -m build && twine check --strict dist/*
```

Please keep core runtime dependencies strictly minimal (`pydantic>=2.6,<3.0` + Python stdlib only).

## High-Impact Ways to Contribute

- **New Obligation Packs:** Follow [packs/CONTRIBUTING_PACKS.md](packs/CONTRIBUTING_PACKS.md) to ship a domain pack in 15 minutes.
- **AST Checks:** Add precision Python AST checks in `src/specledger/verifier/ast_checker.py` with both true-positive and zero-false-positive unit tests.
- **Benchmark Trajectories:** Add realistic executable satisficing & compliant tasks to `src/specledger/benchmarks/suite.py`.
