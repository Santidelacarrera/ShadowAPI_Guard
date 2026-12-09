## What and why

<!-- The user-visible change and the reason for it. Link the issue if there is one. -->

## Checklist

- [ ] `ruff check src tests`, `ruff format --check src tests`, `mypy` and `pytest` pass locally
- [ ] Tests cover the change (positive and negative cases for rules)
- [ ] README and `CHANGELOG.md` (`Unreleased`) updated for user-visible changes
- [ ] Fixtures and examples are synthetic: no real captures, tokens, hostnames or personal data
- [ ] The CLI stays passive and reports contain no header, query or body values
