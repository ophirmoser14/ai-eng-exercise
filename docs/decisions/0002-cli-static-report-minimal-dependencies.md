# 0002 Python CLI with a static report and minimal dependencies

**Status:** Accepted

## Context

Reviewers need to run the solution quickly, offline, without accounts or keys. The timebox rules out building and securing a web application.

## Decision

Build a Python 3.12 package with an `argparse` CLI (`scan`, `triage`, `audit verify`). Output findings as JSON for machines and a static HTML report for people. Use the standard library first; add only `pyyaml` and `jinja2` at runtime, and `pytest` and `ruff` for development. Run lint and tests in GitHub Actions.

## Alternatives considered

- **Web app (FastAPI or Streamlit).** Better triage experience, but costs time on serving, state and auth that adds no governance logic.
- **Graph library (networkx) for lineage.** Not needed for topological ordering and cycle detection at this size; avoids a dependency.
- **pydantic for validation.** Stronger schemas, but dataclasses plus explicit checks are enough and keep the install small.

## Consequences

- Triage is a command, not a screen; the HTML report shows each finding's triage status.
- Input validation is hand-written, so it needs its own tests.
