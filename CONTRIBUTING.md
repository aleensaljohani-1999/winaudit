# Contributing

Contributions are welcome. Please open an issue first to discuss major changes.

## Setup

```bash
git clone https://github.com/aleensaljohani-1999/winaudit.git
cd winaudit
pip install -e ".[dev]"
```

## Running tests

```bash
pytest tests/ -v
```

## Adding a new check

1. Add a new checker class in `winaudit/core/`
2. Return `Finding` objects from `winaudit.models`
3. Add tests in `tests/`
4. Document the finding in `docs/Findings.md`
5. Add a remediation script in `scripts/` if applicable
