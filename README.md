# govscan: data governance risk scanner

[![CI](https://github.com/ophirmoser14/ai-eng-exercise/actions/workflows/ci.yml/badge.svg)](https://github.com/ophirmoser14/ai-eng-exercise/actions/workflows/ci.yml)

A thin vertical slice, built for a 3-hour technical exercise with AI coding agents as the primary implementation tool.

**Where to look first**

1. Run `govscan scan data/sample` (setup under [How to run](#how-to-run)) and open `out/report.html`.
2. [`VERIFICATION.md`](VERIFICATION.md): each requirement with the test that proves it, the answer-key score, and the bugs introduced on purpose to show the tests catch them.
3. [`docs/threat-model.md`](docs/threat-model.md): how govscan itself could be misused, and the control and evidence for each case.
4. The commit history: the build in small steps, each reviewed by a human before it was committed.

## The problem

Banks label data by sensitivity and control who can read it, but labels and access are usually checked separately. The highest-impact risk sits between them. When a table is built from a Restricted column, such as a customer's tax file number, and is labelled Internal, everyone cleared for Internal can now read Restricted data, and nothing flags it because the label says it is fine.

`govscan` reads a data platform's metadata (catalogue, lineage, grants, access logs, and optionally a few sampled values), works out each column's effective classification by following lineage, and reports:

- **Classification leakage:** derived data labelled below its sources
- **Over-privileged access:** people who can read data above their clearance, including exposure caused by leakage
- **Dormant privileged access:** sensitive-data grants unused within a set window
- **Sensitive content under a lower label:** sampled values that hold tax file numbers or card numbers in a column labelled below RESTRICTED, found by pattern-plus-checksum detectors

Every finding carries its evidence. A reviewer accepts or dismisses each one with a reason, and decisions are kept in a hash-chained audit log that detects edited, removed or reordered entries (its limits are under [How to run](#how-to-run)). The tool reports; it never changes anything.

## Status

Complete as a thin slice: all five sessions in [`docs/plan.md`](docs/plan.md) are done, including both stretch items. [`VERIFICATION.md`](VERIFICATION.md) shows the evidence for each requirement.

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

## Limitations

govscan is a demonstration of an approach, not a production tool, and it makes no claim of regulatory compliance.

- **Synthetic data only.** It has been run on the fictional bank in `data/sample/`, nothing real. The answer-key scores in `VERIFICATION.md` show the rules match their specification on data designed alongside them, not how they perform on a real platform.
- **No live connectors.** It reads exported files. Findings are only as good as the export: a missing grant or wrong lineage gives a wrong answer that looks right. The run manifest records exactly which inputs were scanned.
- **Simplified access model.** One level of roles, no roles granted to roles, no row-level or attribute-based policies.
- **Reviewer identity is self-asserted** (a name plus the OS user), and decisions are not signed. There is no authentication and no four-eyes approval.
- **A stale report survives a failed scan.** Bad input or a broken audit log writes no new report, but an earlier one stays in the output folder; its manifest shows its as-of date and input hashes.
- **Triage reasons are free text.** They are length-capped and escaped, but could hold a data value if a reviewer typed one.
- **R4 sees only what was sampled,** and detects only tax file numbers and card numbers. A column whose sampled rows hold no sensitive value passes. Sampling itself is out of scope.
- **The label suggester is a keyword stub; no model is called.** It sees only names. Its suggestions cannot be marked as reviewed, so the same ones reappear on every run.
- **Triage needs POSIX file locking** (macOS, Linux). Scanning and verifying work anywhere; triage on Windows is untested.
- **Reports are protected by file permissions only,** not encrypted.

The threat model lists these as accepted risks alongside the controls for everything else.

## How AI agents were used

Claude (Anthropic) was the coding agent and wrote nearly all of the code, tests and documents, working session by session through the plan. A human directed the work and owned every decision. These controls kept the agent in check:

- **Standing rules.** [`docs/constitution.md`](docs/constitution.md) sets the principles every change must follow; [`AGENTS.md`](AGENTS.md) sets the working rules: offer options with trade-offs, state confidence, speak up when something looks wrong, never weaken a test or edit the answer key to get a pass.
- **The human decides, the record shows why.** Design choices were put to the human as options with a recommendation; the chosen ones are in [`docs/decisions/`](docs/decisions/) (ADRs 0001–0008) with the alternatives considered.
- **Truth before code.** The answer key was written before the rules it tests, and changed only with the human's approval; each change is logged with its reason at the top of the key. The same agent later wrote the rules, so the key is a specification rather than independent proof; when it was written it was cross-checked against a separate brute-force script, which was not kept.
- **Nothing committed without review.** The human saw every change and its commit message before it was committed. The history shows the work in small, working steps.
- **Evidence, not the agent's word.** Before commits the agent critiqued its own work and broke the code on purpose to show the tests catch it; [`VERIFICATION.md`](VERIFICATION.md) lists those checks, including the bugs that first slipped through. CI reruns everything independently on every push.
- **The agent as a threat.** The threat model treats an agent weakening its own tests as a misuse case, with these controls as the answer.

### Where the human overruled the agent

- **The problem.** The agent proposed an experiment readout service; the human chose data governance risk as closer to a bank's audit priorities (ADR 0001).
- **The gate.** The agent recommended failing the scan whenever findings exist, like a linter; the human chose a gate that passes only once every finding has a current human decision, tied to its evidence and with expiry (ADR 0005).
- **Testing evidence, not just firing.** The agent recommended leaving lineage paths out of the answer key, and later testing the "caused by leakage" flag with a unit test only. The human had both put in the key, adding the `mart_collections` case after a deliberately sloppy leak flag slipped past it (`d14c287`).
- **Supply chain.** The agent recommended pinning MarkupSafe; the human chose a hash-locked lock of every package (ADR 0008).
- **Scope.** The agent recommended cutting both stretch items; the human kept them (R4 and the label suggester).
- **Printing.** The agent suggested expanding all findings so the report prints in full; the human declined, since printing a Confidential report is itself a risk.

### What the agent got wrong, and how it was caught

- **Overclaiming the evidence.** Early on, the agent said a prompt and decision log would be the main evidence for this exercise. Challenged, it conceded it had overstated this; the log was left out and decisions went into ADRs and commit messages instead.
- **Self-critique the human required before every commit** found: an `fcntl` import that would have crashed `scan` on Windows; a lock file resolved on Python 3.13 that would have failed CI on 3.12; the agent's own `.gitignore` rule hiding the report template; a fingerprint test whose severity change stepped CRITICAL up to CRITICAL, so it tested nothing; a threat-model row citing the secret scan as evidence that reports are not committed; and the stub suggester labelled "AI-generated".
- **Commit messages.** The human checked each proposed message against the assignment, which caught an overclaim ("the one control that had no test") among others.
- **Dependabot.** The agent's first configuration produced paired pull requests that could never pass CI. The human asked for the recommended practice, chose version ranges in `pyproject.toml` with exact versions only in the lock (ADR 0008), and merged the update.
- **After the build.** A review the human ran on the finished repository found that accepted R3 decisions reopened on any later scan, because the fingerprint included the as-of date. It was fixed with a test (see `VERIFICATION.md`).

## Documentation

- [`docs/constitution.md`](docs/constitution.md): principles every change follows
- [`docs/plan.md`](docs/plan.md): scope, design, verification approach
- [`docs/decisions/`](docs/decisions/): architecture decision records
- [`VERIFICATION.md`](VERIFICATION.md): each requirement with the test that proves it, the answer-key score per rule, and the bugs introduced on purpose to show the tests catch them
- [`docs/threat-model.md`](docs/threat-model.md): misuse cases, the control for each and the test that proves it, accepted risks
- [`AGENTS.md`](AGENTS.md): working rules for AI coding agents
