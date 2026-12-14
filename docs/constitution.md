# Constitution

The principles below govern every change to this repository. They change only by an explicit decision recorded in `docs/decisions/`. When a task conflicts with a principle, the principle wins and the conflict is raised, not worked around.

## Purpose

`govscan` finds data governance risks in a data platform's metadata: sensitive data that has leaked into less-protected places, people who can read data above their clearance, and privileged access nobody uses. It reports risks with evidence so that a person can decide what to do. It is a thin vertical slice, built to be credible inside a regulated financial institution, not a production product.

## How the tool behaves

1. **Report, never act.** The tool reads metadata and writes findings. It does not change labels, revoke access or touch any data platform. Remediation is a human decision.

2. **Humans decide.** Every finding is a proposal. A reviewer accepts or dismisses it, with a mandatory reason. If AI is used anywhere, it suggests; a deterministic check or a human confirms before anything counts.

3. **Every finding carries its evidence.** A finding states the rule that fired, the records that triggered it (labels, lineage path, grant, last access) and a suggested remediation. A finding a reviewer cannot verify from its own content is a defect.

4. **Deterministic and reproducible.** The same inputs produce the same findings, in the same order, with the same IDs. Time-based rules use an explicit as-of date, never the wall clock.

5. **Fail safe, not silent.** Inputs are validated before analysis; malformed input (unknown labels, dangling references, lineage cycles) stops the run with a clear error. Where the tool cannot decide, such as a column with no label, it reports the gap rather than passing it. An empty report means no rule fired, not that the platform is compliant, and the report says so.

6. **Honest scope.** Limitations and out-of-scope items are stated in the README. Nothing claims regulatory compliance; references to frameworks describe the problem space, not a certification.

## Data and security

7. **Synthetic data only.** No real customer, employee or organisational data, and no secrets, ever enter the repository.

8. **Least data, least privilege.** The tool works on metadata, not data contents. Any value sampling (stretch rule R4) is minimal, masked and stays inside the process. A real deployment would run under a read-only identity.

9. **Outputs are sensitive.** A findings report is a map of where data is exposed. Reports and audit logs are treated as Confidential, are never committed to the repository, and never contain data values: evidence names datasets, columns, labels and principals, and any sampled value is masked.

10. **Inputs are untrusted.** Input files are parsed safely, nothing from them is ever executed, and everything rendered in the HTML report is escaped. Output from any AI component is untrusted in the same way and is validated against the allowed labels before use.

11. **Provenance and accountability.** Every run records the tool version, configuration, a hash of each input file and the as-of date. Every triage decision records who made it, when and why, in an append-only log in which edits or deletions are detectable.

## How it is built

12. **Agents propose, humans approve.** AI coding agents are the primary implementers, under human direction. No change is committed or pushed without human review and approval. Agents never receive credentials beyond repository access, or any real data. Tests, not the agent's own report, are the evidence that agent-written code works.

13. **Truth is defined before code.** The synthetic dataset ships with an answer key of planted issues and known-clean cases, written before the rules. Tests measure the rules against it. The answer key changes only with human approval and a recorded reason, never to make a test pass.

14. **Simple, offline, one command.** A reviewer can install, run the scan on the sample data and run the tests with no network access and no API keys. Standard library first; each dependency is justified and pinned.

## Definition of done

A change is done when lint and tests pass locally and in CI, the docs it affects are updated in the same change, the task in `docs/plan.md` is ticked, and the human has approved the commit.
