# Technical plan

## Problem

Data platforms label data by sensitivity and control who can read it, but the two are usually checked separately. The risk that matters often sits between them. When a table is built from a Restricted column (for example a customer's tax file number) and is labelled Internal, the label is wrong *and* everyone cleared for Internal can now read Restricted data. `govscan` works out each column's **effective** classification by propagating labels through lineage, then checks access against that effective level.

## Scope

**Core**

- R1 Classification leakage
- R2 Over-privileged access (against effective classification)
- R3 Dormant privileged access
- Findings report (JSON and HTML)
- Triage with reasons, recorded in a hash-chained audit log; a scan gate that passes only when every finding has a current decision (ADR 0005)

**Stretch, in order**

1. R4 Sensitive content under a lower label: deterministic detectors on sampled values (patterns plus checksums: Luhn and the TFN check digit), ADR 0006. Built.
2. Optional AI label suggester behind an interface, off by default, offline stub, confirmed by a detector or a human (ADR 0003, ADR 0007). Built: names and labels only, output validated, suggestions shown apart from findings and never gated, scored against the answer key.

**Out of scope:** live connectors to real platforms, a web UI, authentication, automatic remediation, row-level or attribute-based access policies, nested roles (roles granted to roles).

## Domain model

Classification levels, ordered: `PUBLIC < INTERNAL < CONFIDENTIAL < RESTRICTED`. A generic four-tier scheme is used; a real deployment would map the organisation's own scheme onto it.

| Input file | Contents |
| --- | --- |
| `catalogue.csv` | dataset, column, declared classification, owner |
| `lineage.csv` | source dataset.column → target dataset.column |
| `principals.csv` | principal id, team, clearance level |
| `roles.csv` | principal id, role (membership; one level only) |
| `grants.csv` | grantee type (`principal` or `role`), grantee, dataset, granted date |
| `access_log.csv` | principal id, dataset, access date |
| `samples.csv` | optional: dataset, column, sampled value, for R4 only (at most 100 per column; synthetic in the sample data) |
| `scan.yaml` | as-of date, dormancy window (default 90 days) |
| `expected_findings.yaml` | answer key: planted issues and known-clean cases (sample data only) |

**Effective classification** of a column is the maximum of its declared label and the effective classification of every upstream column, computed in topological order over the lineage graph. A cycle is an input error. A dataset's effective classification is the maximum over its columns.

## Rules

| ID | Fires when | Evidence | Severity |
| --- | --- | --- | --- |
| R1 | a column's effective classification is above its declared label | the column, its declared and effective labels, the lineage path to the highest-classified source | by the effective level; raised one step when the gap is 2+ levels |
| R2 | a principal with access (directly or through a role) has clearance below the dataset's effective classification | principal, clearance, access path (direct or via role), dataset's declared and effective levels, whether the exposure exists only because of an R1 leak, and the IDs of the R1 findings that raise the dataset above the principal's clearance | by the effective level; raised one step when caused by leakage |
| R3 | a principal's access (direct or through a role) to a CONFIDENTIAL or RESTRICTED dataset has no use within the dormancy window before the as-of date | principal, access path, last access (or none), window | by the dataset's effective level |
| R4 | a detector (TFN, payment card) matches at least half of a column's distinct sampled values (minimum 3), and implies a level above the column's effective classification (ADR 0006) | the column, its declared, effective and implied levels, each detector with matched and sampled counts; never a value | by the implied level; raised one step when the gap is 2+ levels |

Severity levels are `LOW < MEDIUM < HIGH < CRITICAL`, fixed in code (ADR 0004).

R3 counts access on any date from (as-of date − dormancy window) to the as-of date, both ends included, and ignores access events dated after the as-of date. All rules likewise ignore grants dated after the as-of date, so a scan describes the platform as it stood on that date.

R1's lineage path runs from the origin to the flagged column. The origin is the furthest-upstream column declared at the effective level: the one with the smallest depth, where depth is the most lineage hops from any column with no sources (so a shortcut edge does not make a column count as further upstream). Ties go to the alphabetically first column. Where several routes lead from the origin, the shortest is shown; among equally short routes, the one whose columns, read back from the flagged column, come first alphabetically.

R1 and R4 give one finding per column; R2 and R3 give one finding per principal and dataset, listing every access path. A principal's access is the union of direct grants and grants to the roles they hold; evidence always shows which path gave the access. Each finding has a stable ID derived from its rule and subject, so that triage decisions survive re-runs.

## Triage and the gate

A reviewer accepts (a real risk, acknowledged until a review-by date) or dismisses (not a risk) a finding with `govscan triage`, giving a reason and their name. `govscan triage` re-runs the scan and refuses an ID that is not in it. The decision is appended to the audit log with a fingerprint of the finding's severity and evidence, and a review-by date (default 90 days after the as-of date, at most a year). When `govscan scan --audit-log` applies the log, a finding with no decision is `untriaged`; one whose evidence has changed since the decision is `needs review`; one whose review-by date is before the as-of date is `expired`. The scan exits 1 if any finding is in one of those three states (`--fail-on untriaged`, the default), so a pipeline passes only once every current finding has a current human decision. A log that fails verification stops the scan with exit 3. ADR 0005 records the reasoning.

## Architecture

```
inputs (CSV/YAML) → load + validate → model → lineage engine → rules → findings
                                                                     ├→ report (JSON, HTML)
                                                     triage CLI ─────┴→ audit log (JSONL, hash-chained)
```

```
src/govscan/
  models.py      typed records and the classification enum
  loader.py      reads and validates inputs; fails loudly
  lineage.py     graph, cycle check, effective classification
  detectors.py   pattern-plus-checksum detectors for sampled values (R4)
  rules/         one module per rule, a shared Finding type
  suggester.py   label suggester interface, keyword stub, validation of its output
  report.py      JSON and HTML output
  triage.py      decisions, evidence fingerprints, statuses, the gate
  audit.py       append-only hash-chained log, verification
  cli.py         `govscan scan`, `govscan triage`, `govscan audit verify`
data/sample/     synthetic bank platform plus answer key
tests/
```

**Stack:** Python 3.12, standard library first. Planned dependencies: `pyyaml` (config and answer key), `jinja2` (HTML report), `pytest` and `ruff` (dev only). The CLI uses `argparse`. CI on GitHub Actions runs lint and tests from session 2, and from session 5 installs from a hash-locked file and runs a dependency audit and secret scan (ADR 0008). ADR 0002 records the reasoning.

## Security controls

These implement the data and security principles in the constitution.

| Control | Where |
| --- | --- |
| `yaml.safe_load` only; CSVs parsed as data, never evaluated | `loader.py` |
| Label suggester output validated against allowed columns, labels and reason length; never sees values; never gated (ADR 0007) | `suggester.py` |
| Jinja autoescape always on in the HTML report | `report.py` |
| No data values in evidence: R4 reports counts, never a sampled value, not even masked (ADR 0006); sampled values are left out of the platform's printed form | rules, `detectors.py`, `models.py` |
| Run manifest: tool version, config, SHA-256 of each input, as-of date | `report.py` |
| Hash-chained audit log, reviewer identity on every entry, `audit verify` command | `audit.py`, `cli.py` |
| Generated reports and audit logs excluded by `.gitignore` | repo root |
| Dependency versions pinned in a hash-locked file that CI installs from, transitive packages and the build tool included; compatible ranges in `pyproject.toml` | `requirements/ci.txt`, `pyproject.toml` (ADR 0008) |
| Secret scanning of the whole history (gitleaks, pinned by checksum) and `pip-audit` dependency check; Dependabot update proposals | CI, `.github/dependabot.yml` (ADR 0008) |
| Threat model: assets, misuse cases, controls and the evidence for each, accepted risks | `docs/threat-model.md` |

## Verification

- Unit tests for each module, including failure cases (bad labels, dangling references, cycles).
- An answer-key test: every planted issue is found with the expected rule and severity, and no finding fires on a known-clean case. Results are reported as recall and false positives per rule.
- Determinism test: two runs produce byte-identical JSON.
- Audit test: tampering with any log entry is detected by `govscan audit verify`; a head hash saved earlier detects truncation or rewriting.
- Triage tests: changed evidence reopens a decision, decisions lapse after their review-by date, the gate's exit codes, a broken or malformed log stops the scan.
- `VERIFICATION.md` maps each core requirement to the test or output that evidences it.

## Synthetic data design

A fictional retail bank with about 15 datasets across customer, accounts, payments and marketing domains, 3–4 lineage layers (raw → cleaned → mart → report), about 20 principals across teams with mixed clearances, and a handful of roles. Small enough for a reviewer to read in full. The answer key is written first and covers:

- direct leakage (one hop) and transitive leakage (several hops)
- leakage that causes over-privileged access, and over-privilege with no leakage
- over-privileged access granted through a role, not directly
- dormant access, including one used just inside the window (must not fire)
- clean derived tables that correctly inherit labels (must not fire)

## Sessions

Each session starts by reading `AGENTS.md` and ends with a commit that leaves the repo working.

- [x] **1. Foundations:** constitution, agent guide, plan, decisions
- [x] **2. Skeleton and data:** package layout, models, loader with validation, synthetic data and answer key, minimal CI (lint and tests)
- [x] **3. Engine and rules:** lineage engine, R1–R3, answer-key tests
- [x] **4. Report and triage:** JSON and HTML report, triage CLI, hash-chained audit log
- [x] **5. Finish:** stretch items if time allows, CI security scans, threat model, `VERIFICATION.md`, README (how to run, limitations, how AI agents were used)

## Risks

| Risk | Mitigation |
| --- | --- |
| Rules and data designed together, so tests are circular | Answer key written before rules; clean cases must not fire; answer key never edited to pass |
| Running over the timebox | Stretch items are cut first; each session ends in a working state |
| Reads as a script, not a solution | Validation, stable IDs, triage workflow, audit log, CI |
| Overclaiming regulatory fit | Constitution principle 6; limitations in README |
| The report itself leaks sensitive data | Constitution principle 9; values never in evidence; outputs gitignored |
