# Technical plan

## Problem

Data platforms label data by sensitivity and control who can read it, but the two are usually checked separately. The risk that matters often sits between them. When a table is built from a Restricted column (for example a customer's tax file number) and is labelled Internal, the label is wrong *and* everyone cleared for Internal can now read Restricted data. `govscan` works out each column's **effective** classification by propagating labels through lineage, then checks access against that effective level.

## Scope

**Core**

- R1 Classification leakage
- R2 Over-privileged access (against effective classification)
- R3 Dormant privileged access
- Findings report (JSON and HTML)
- Triage with reasons, recorded in a hash-chained audit log

**Stretch, in order**

1. R4 Unlabelled sensitive data: deterministic detectors on sampled values (patterns plus checksums such as Luhn and the TFN check digit)
2. Optional AI label suggester behind an interface, off by default, offline stub, confirmed by a detector or a human (ADR 0003)

**Out of scope:** live connectors to real platforms, a web UI, authentication, automatic remediation, row-level or attribute-based access policies, multi-hop permission inheritance (groups of groups).

## Domain model

Classification levels, ordered: `PUBLIC < INTERNAL < CONFIDENTIAL < RESTRICTED`. A generic four-tier scheme is used; a real deployment would map the organisation's own scheme onto it.

| Input file | Contents |
| --- | --- |
| `catalogue.csv` | dataset, column, declared classification, owner |
| `lineage.csv` | source dataset.column → target dataset.column |
| `principals.csv` | principal id, team, clearance level |
| `grants.csv` | principal id, dataset, granted date |
| `access_log.csv` | principal id, dataset, access date |
| `scan.yaml` | as-of date, dormancy window (default 90 days), severity thresholds |
| `expected_findings.yaml` | answer key: planted issues and known-clean cases (sample data only) |

**Effective classification** of a column is the maximum of its declared label and the effective classification of every upstream column, computed in topological order over the lineage graph. A cycle is an input error. A dataset's effective classification is the maximum over its columns.

## Rules

| ID | Fires when | Evidence | Severity |
| --- | --- | --- | --- |
| R1 | a column's effective classification is above its declared label | the column, its declared and effective labels, the lineage path to the highest-classified source | by size of the gap and the effective level |
| R2 | a principal with a grant has clearance below the dataset's effective classification | principal, clearance, grant, dataset's declared and effective levels, and whether the exposure exists only because of an R1 leak | by the effective level; raised one step when caused by leakage |
| R3 | a grant to a CONFIDENTIAL or RESTRICTED dataset has no access within the dormancy window before the as-of date | grant, last access (or none), window | by the dataset's effective level |

Each finding has a stable ID derived from its rule and subject, so that triage decisions survive re-runs.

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
  rules/         one module per rule, a shared Finding type
  report.py      JSON and HTML output
  audit.py       append-only hash-chained log, verification
  cli.py         `govscan scan`, `govscan triage`, `govscan audit verify`
data/sample/     synthetic bank platform plus answer key
tests/
```

**Stack:** Python 3.12, standard library first. Planned dependencies: `pyyaml` (config and answer key), `jinja2` (HTML report), `pytest` and `ruff` (dev only). The CLI uses `argparse`. CI runs lint and tests on GitHub Actions. ADR 0002 records the reasoning.

## Verification

- Unit tests for each module, including failure cases (bad labels, dangling references, cycles).
- An answer-key test: every planted issue is found with the expected rule and severity, and no finding fires on a known-clean case. Results are reported as recall and false positives per rule.
- Determinism test: two runs produce byte-identical JSON.
- Audit test: tampering with any log entry is detected by `govscan audit verify`.
- `VERIFICATION.md` maps each core requirement to the test or output that evidences it.

## Synthetic data design

A fictional retail bank with about 30 datasets across customer, accounts, payments, risk and marketing domains, 3–4 lineage layers (raw → cleaned → mart → report), and about 40 principals across teams with mixed clearances. The answer key is written first and covers:

- direct leakage (one hop) and transitive leakage (several hops)
- leakage that causes over-privileged access, and over-privilege with no leakage
- dormant grants, including one just inside the window (must not fire)
- clean derived tables that correctly inherit labels (must not fire)

## Sessions

Each session starts by reading `AGENTS.md` and ends with a commit that leaves the repo working.

- [x] **1. Foundations:** constitution, agent guide, plan, decisions
- [ ] **2. Skeleton and data:** package layout, models, loader with validation, synthetic data and answer key, CI
- [ ] **3. Engine and rules:** lineage engine, R1–R3, answer-key tests
- [ ] **4. Report and triage:** JSON and HTML report, triage CLI, hash-chained audit log
- [ ] **5. Finish:** stretch items if time allows, `VERIFICATION.md`, README (how to run, limitations, how AI agents were used)

## Risks

| Risk | Mitigation |
| --- | --- |
| Rules and data designed together, so tests are circular | Answer key written before rules; clean cases must not fire; answer key never edited to pass |
| Running over the timebox | Stretch items are cut first; each session ends in a working state |
| Reads as a script, not a solution | Validation, stable IDs, triage workflow, audit log, CI |
| Overclaiming regulatory fit | Constitution principle 10; limitations in README |
