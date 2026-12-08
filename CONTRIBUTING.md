# Contributing

Thanks for improving EvilWAF.

## Before You Open a PR

- Keep changes focused and small (one concern per PR).
- Describe risk/impact, especially for networking, TLS, proxy, and scanner logic.
- Prefer additive changes over broad refactors.

## Local Validation

Work inside the repository virtualenv (never `sudo pip`):

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.lock -r requirements-dev.txt
```

Then run the same gates CI enforces:

```bash
# Tests + coverage (CI requires 100% over evilwaf/core/ and evilwaf/chemistry/)
coverage run --source=evilwaf.core,evilwaf.chemistry -m unittest discover -s tests -v
coverage report -m --fail-under=100

# Lint, format, types
ruff check evilwaf --select F,E9
black --check evilwaf/core/models.py evilwaf/core/pipeline.py
mypy --strict --follow-imports=skip --ignore-missing-imports evilwaf/core/models.py evilwaf/core/pipeline.py

# Dependency audit
pip-audit -r requirements.lock
```

If you touch `requirements.in`, regenerate the lockfile so the `lockfile` CI job stays green:

```bash
pip-compile --strip-extras --resolver=backtracking --output-file requirements.lock requirements.in
```

If you changed runtime behavior, include a short reproducible test or command output in the PR description.

## Commit Guidelines

- Use concise, imperative commit messages.
- Include scope when useful, for example: `core: ...`, `chemistry: ...`, `docs: ...`, `ci: ...`.
- Avoid mixing unrelated cleanup with behavioral changes.

## Pull Request Checklist

- What changed and why.
- Any user-facing behavior changes.
- Security impact and mitigation notes (if applicable).
- Manual validation steps.
- Linked issue(s), if available.

## Security Reports

Please do not disclose vulnerabilities in public issues. Use the repository Security tab and private advisory flow.
