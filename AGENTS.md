# Agent guide

Instructions for AI coding agents working in this repository. Read this file first in every session.

## Working with the human

The human owns every decision. The agent's job is to make those decisions easy and well informed.

- **Offer options, don't decide.** For any choice that shapes the work, present 2–3 concrete options with their trade-offs and your recommendation, then wait. Routine implementation details within an agreed design don't need a question.
- **State your confidence.** Give a confidence level with recommendations and claims, and say what it rests on. Separate what you checked from what you assume.
- **Speak up.** If an instruction, plan or decision looks wrong, risky or inconsistent with the constitution, say so plainly before acting, even if it was the human's idea. Disagreement with reasons is more useful than agreement.
- **Ask when unsure.** If the plan is ambiguous or seems wrong, ask rather than guess.
- **Be plain and brief.** Lead with the answer. Use plain language. Report what was done and what is left, not a narration of every step.

## Start of session

1. Read `docs/constitution.md` (principles; these override any task) and `docs/plan.md` (scope, design, session list).
2. Find the next unticked session in `docs/plan.md` and confirm its goal with the human before writing code.
3. Check `docs/decisions/` before making a choice that an existing decision already covers.

## While working

- Work only on the current session's scope. Raise anything else as a suggestion; don't build it.
- Write or update tests alongside code. Run the tests before every commit.
- Never edit `data/sample/expected_findings.yaml` to make a test pass. If a rule and the answer key disagree, stop and report the disagreement to the human; the answer key changes only with their approval and a recorded reason.
- Don't skip, weaken or delete tests, or disable lint rules, to get a pass. Raise the problem instead.
- Don't add a dependency, change an input format or change a rule's definition without a new decision record in `docs/decisions/` (copy the format of an existing one).
- No real data, no secrets, no network calls in code or tests.
- Keep docs in step with code in the same commit.

## Committing

- Commit at each meaningful checkpoint, not only at the end of a session (for example, "data model and loader", then "synthetic data and answer key"). Each commit leaves the repo working, with lint and tests passing.
- Before every commit, show the human the changes and the proposed message, and wait for explicit approval. Never commit or push without it.
- Once approved, commit with a message that states what changed and why, in the imperative (e.g. `Add lineage engine with cycle detection`), and push to `main`.

## End of session

1. Run lint and tests; both must pass.
2. Tick the session in `docs/plan.md` and update the README if behaviour changed.
3. Make the final commit for the session, following the committing rules above.

## Repository map

| Path | Purpose |
| --- | --- |
| `docs/constitution.md` | Principles and definition of done |
| `docs/plan.md` | Scope, design, verification approach, session list |
| `docs/decisions/` | Architecture decision records |
| `src/govscan/` | Package source (from session 2) |
| `data/sample/` | Synthetic inputs and answer key (from session 2) |
| `tests/` | Test suite (from session 2) |

## Commands

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"          # install with dev tools
govscan scan data/sample         # validate and scan the sample data
pytest                           # run the tests
ruff check . && ruff format --check .   # lint and format check (CI runs both)

# After changing a dependency in pyproject.toml, regenerate the lock with Python 3.12 (ADR 0008)
pip-compile --generate-hashes --allow-unsafe --extra dev --strip-extras \
  --build-deps-for=editable --output-file requirements/ci.txt pyproject.toml
```
