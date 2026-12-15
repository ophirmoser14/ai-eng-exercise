# govscan: data governance risk scanner

A thin vertical slice, built in a 3-hour timebox with AI coding agents as the primary implementation tool.

## The problem

Banks label data by sensitivity and control who can read it, but labels and access are usually checked separately. The highest-impact risk sits between them. When a table is built from a Restricted column, such as a customer's tax file number, and is labelled Internal, everyone cleared for Internal can now read Restricted data, and nothing flags it because the label says it is fine.

`govscan` reads a data platform's metadata (catalogue, lineage, grants, access logs, and optionally a few sampled values), works out each column's effective classification by following lineage, and reports:

- **Classification leakage:** derived data labelled below its sources
- **Over-privileged access:** people who can read data above their clearance, including exposure caused by leakage
- **Dormant privileged access:** sensitive-data grants unused within a set window
- **Sensitive content under a lower label:** sampled values that hold tax file numbers or card numbers in a column labelled below RESTRICTED, found by pattern-plus-checksum detectors

Every finding carries its evidence. A reviewer accepts or dismisses each one with a reason, and decisions are kept in a tamper-evident audit log. The tool reports; it never changes anything.

## Status

In progress. See [`docs/plan.md`](docs/plan.md) for scope and progress.

## How to run

Requires Python 3.12 or later. No network access or API keys are needed after install.

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
govscan scan data/sample
pytest
```

`data/sample/` holds a fictional retail bank: 17 datasets, 22 people and 5 roles, with planted governance issues. `data/sample/expected_findings.yaml` is the answer key the rules are tested against: every finding the scan should produce, and the look-alike cases that must not fire. `govscan scan` validates the inputs, runs rules R1–R4 and prints a table of findings: a stable ID, the rule, the severity, the triage status and the subject. It also writes two reports to `out/` (change with `--out`): `findings.json` for tools and `report.html` for people, a single offline page that loads and runs nothing. Both give every finding's evidence and suggested remediation, plus a run manifest: tool version, settings, as-of date and a SHA-256 hash of each input file. The same inputs always give byte-identical reports. On the sample data it produces exactly the 18 findings in the answer key.

For the exact package set CI uses, with every file checked against its SHA-256 hash, install from the lock instead (Python 3.12 on Linux):

```bash
pip install --require-hashes -r requirements/ci.txt
pip install --no-deps --no-build-isolation --no-index -e . && pip check
```

R4 reads an optional `samples.csv` of a few sampled values per column (the sample data's values are synthetic: generated checksum-valid TFNs and published test card numbers). Values never leave the process: R4 findings give counts such as `tfn: 4 of 6 distinct sampled values`, not values, masked or otherwise. Without `samples.csv` the scan says R4 did not run rather than reporting zero, and columns with too few distinct values to judge are listed. See [ADR 0006](docs/decisions/0006-r4-sensitive-content-detectors.md).

To review findings, record a decision on each, then scan again with the log:

```bash
govscan triage data/sample R2-3f1bae29 --decision accept \
  --reason "Needed until the TFN is masked upstream; owner signed off" \
  --reviewer "Your Name" --audit-log audit.jsonl
govscan scan data/sample --audit-log audit.jsonl
```

Accept means a real risk, acknowledged until a review-by date (default 90 days after the as-of date, at most a year; set with `--review-by`); dismiss means not a risk. Each finding then shows a status: untriaged, accepted, dismissed, needs review (its evidence changed after the decision) or expired. `govscan scan` exits 1 while any finding is untriaged, needs review or expired, so it can gate a pipeline; `--fail-on any` fails on any finding and `--fail-on none` never fails. Exit 2 means bad input; exit 3 means the audit log failed verification, which stops the scan. Reviewer names are self-asserted: govscan has no authentication. See [ADR 0005](docs/decisions/0005-triage-gate-fingerprint-expiry.md).

Triage decisions are kept in an append-only audit log (JSON Lines). Each entry carries the hash of the one before it, so `govscan audit verify <log>` detects any entry that was changed, removed, inserted or reordered, and prints the head hash. A chain alone cannot show entries cut off the end, or a log rewritten from scratch. For that, keep a copy of the head hash somewhere else (a CI job, a second reviewer) and later run `govscan audit verify <log> --contains <hash>`, which fails unless that entry is still in the log. Signing entries would close the gap without a saved hash, but needs a secret key, which this offline tool does not hold.

### Optional label suggester

`govscan scan data/sample --suggest-labels stub` adds a section of unconfirmed label suggestions to the report: columns whose name suggests a higher label than they have, such as `caller_email` labelled INTERNAL. The suggester sits behind an interface a language model could implement, but **the shipped `stub` is a keyword matcher and no model is called**. It sees column names and labels only, never values. Its output is treated as untrusted: anything naming an unknown column or label, or with a malformed reason, is dropped and counted. Suggestions are not findings: they are not triaged and never affect the gate, and one counts as confirmed only when an R4 finding agrees. A test scores the suggester against the answer key, which is how a real model would be measured. See [ADR 0007](docs/decisions/0007-label-suggester-interface-and-stub.md).

Reports are a map of where data is exposed, so treat them as Confidential: the output folder is gitignored and reports hold names and labels, never data values.

## Documentation

- [`docs/constitution.md`](docs/constitution.md): principles every change follows
- [`docs/plan.md`](docs/plan.md): scope, design, verification approach
- [`docs/decisions/`](docs/decisions/): architecture decision records
- [`VERIFICATION.md`](VERIFICATION.md): each requirement with the test that proves it, the answer-key score per rule, and the bugs introduced on purpose to show the tests catch them
- [`docs/threat-model.md`](docs/threat-model.md): misuse cases, the control for each and the test that proves it, accepted risks
- [`AGENTS.md`](AGENTS.md): working rules for AI coding agents

How to run it, verification evidence, limitations and how AI agents were used will be added as the build proceeds.
