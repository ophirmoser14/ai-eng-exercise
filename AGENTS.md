# Agent guide

Instructions for AI coding agents working in this repository. Read this file first in every session.

## Start of session

1. Read `docs/constitution.md` (principles; these override any task) and `docs/plan.md` (scope, design, session list).
2. Find the next unticked session in `docs/plan.md` and confirm its goal with the human before writing code.
3. Check `docs/decisions/` before making a choice that an existing decision already covers.

## While working

- Work only on the current session's scope. Raise anything else as a suggestion; don't build it.
- Write or update tests alongside code. Run the tests before every commit.
- Never edit `data/sample/expected_findings.yaml` to make a test pass. If a rule and the answer key disagree, stop and report the disagreement to the human; the answer key changes only with their approval and a recorded reason.
- Don't add a dependency, change an input format or change a rule's definition without a new decision record in `docs/decisions/` (copy the format of an existing one).
- No real data, no secrets, no network calls in code or tests.
- Keep docs in step with code in the same commit.

## End of session

1. Run lint and tests; both must pass.
2. Tick the session in `docs/plan.md` and update the README if behaviour changed.
3. Show the human the proposed changes and commit message, and wait for explicit approval. Never commit or push without it.
4. Once approved, commit with a message that states what changed and why, in the imperative (e.g. `Add lineage engine with cycle detection`), and push to `main`.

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

To be filled in during session 2 (install, scan, test, lint).
