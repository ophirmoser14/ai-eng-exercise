# Constitution

The principles below govern every change to this repository. They change only by an explicit decision recorded in `docs/decisions/`. When a task conflicts with a principle, the principle wins and the conflict is raised, not worked around.

## Purpose

`govscan` finds data governance risks in a data platform's metadata: sensitive data that has leaked into less-protected places, people who can read data above their clearance, and privileged access nobody uses. It reports risks with evidence so that a person can decide what to do. It is a thin vertical slice, built to be credible inside a regulated financial institution, not a production product.

## Principles

1. **Report, never act.** The tool reads metadata and writes findings. It does not change labels, revoke access or touch any data platform. Remediation is a human decision.

2. **Humans decide.** Every finding is a proposal. A reviewer accepts or dismisses it, with a mandatory reason. If AI is used anywhere, it suggests; a deterministic check or a human confirms before anything counts.

3. **Every finding carries its evidence.** A finding states the rule that fired, the exact records that triggered it (labels, lineage path, grant, last access) and a suggested remediation. A finding a reviewer cannot verify from its own content is a defect.

4. **Deterministic and reproducible.** The same inputs produce the same findings, in the same order, with the same IDs. Time-based rules use an explicit as-of date, never the wall clock.

5. **Fail loudly on bad input.** Inputs are validated against a schema before analysis. Unknown labels, dangling references and lineage cycles stop the run with a clear error rather than producing partial results.

6. **Truth is defined before code.** The synthetic dataset ships with an answer key of planted issues and known-clean cases, written before the rules. Tests measure the rules against the answer key. The answer key is never edited to make a test pass; a disagreement is investigated and the outcome recorded.

7. **Synthetic data only.** No real customer, employee or organisational data, and no secrets, ever enter the repository. Sample values that look like identifiers are generated, and checksum-valid ones are clearly synthetic.

8. **Tamper-evident decisions.** Triage decisions go to an append-only audit log in which each entry is chained to the previous one by hash, so that edits or deletions are detectable.

9. **Simple, offline, one command.** Standard library first; each third-party dependency is justified. A reviewer can install, run the scan on the sample data and run the tests with no network access and no API keys.

10. **Honest scope.** Limitations and out-of-scope items are stated in the README. Nothing claims regulatory compliance; references to frameworks describe the problem space, not a certification.

## Definition of done

A change is done when its tests pass locally and in CI, the docs it affects are updated in the same commit, and the task in `docs/plan.md` is ticked.
