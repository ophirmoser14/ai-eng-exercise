# 0006 R4: sensitive content under a lower label, found by deterministic detectors

**Status:** Accepted

## Context

R1 finds sensitive data that reaches a column through lineage. It cannot see sensitive data that arrives with no lineage trail: a tax file number typed into a free-text notes field, or card numbers loaded from an outside file into a column labelled CONFIDENTIAL. Only the values show it. Stretch item 1 in the plan adds a rule for this, which needs a new input (sampled values) and a new rule definition, so it is recorded here.

## Decision

- **New optional input, `samples.csv`** (`dataset,column,value`): a few sampled values per column. Every column must be in `catalogue.csv`. At most 100 values per column and 1,000 characters per value, so sampling stays minimal (principle 8). If the file is absent, R4 does nothing. Its hash goes in the run manifest like any other input. The sample data holds synthetic values only: generated checksum-valid TFNs and publicly documented test card numbers.
- **Detectors.** Each value is searched for runs of digits, allowing single spaces or hyphens between digits. Because a separator can join two numbers as easily as split one ("ref 12 116295044"), every sequence of consecutive groups within a run is checked, not only the whole run. A candidate matches:
  - `tfn`: exactly 9 digits that pass the TFN check digit (weights 1, 4, 3, 7, 5, 8, 6, 9, 10; sum divisible by 11)
  - `card`: 13 to 19 digits that pass the Luhn check

  Runs of one repeated digit (such as `000000000`, a common placeholder) never match. Both detectors imply RESTRICTED.
- **Threshold.** A detector matches a column when the column has at least 3 distinct non-empty sampled values and at least half of them contain a match. Any 9-digit number passes the TFN check about 1 time in 11, so one hit is not evidence. Values are counted once each: the same dummy value pasted into every row is one piece of evidence, not several.
- **R4 fires** when a matching detector's implied level is above the column's **effective** classification. It compares with the effective level, not the declared one, so a column already raised by lineage (and reported by R1) is not reported twice.
- **Severity** follows ADR 0004 as for R1: by the implied level, raised one step when the gap to the effective level is 2 or more.
- **Evidence** names the column, its owner, declared, effective and implied levels, and for each matching detector how many values matched out of how many were sampled. It never holds a value, masked or not. Values stay inside the loader and the detector; they are left out of the platform's printed form.
- **Coverage is reported, not implied.** Without `samples.csv`, R4's count is null (not zero) in the JSON report, and the CLI and HTML say R4 did not run; an empty report then names only R1-R3. Columns with fewer than 3 distinct values are listed as not judged. A quiet R4 must never read as a clean one (principle 5).
- **R4 does not change effective classification.** Its remediation is to relabel and rescan; the rescan then carries the new label through lineage, and R1 and R2 follow. Feeding R4 results into lineage in the same run would make R1 and R2 depend on sampling.

## Alternatives considered

- **Fire only on unlabelled columns.** Matches the plan's first wording, but the loader would have to accept blank labels and lineage would need a rule for them. The loader rejecting blank labels already fails safe (principle 5), and a wrong label is as risky as a missing one.
- **Fire on any single match.** More recall, but frequent false positives on 9-digit ID columns.
- **Show a masked example value in evidence.** Slightly more convincing, but puts part of a value into a report read by people who may not be cleared for the data, into the append-only audit log through the fingerprint and quoted reasons, and makes the fingerprint change whenever samples change.
- **Feed detections into lineage.** Would find downstream exposure in one run, at the cost of making every rule depend on which rows were sampled.

## Consequences

- R4 is only as good as the sample: a column whose sampled rows happen to hold no sensitive values passes. The README states this.
- Old 8-digit TFNs, numbers written with other separators, and other identifiers (Medicare numbers, BSB and account numbers) are not detected.
- A sampling job is out of scope; `samples.csv` is supplied by whoever runs the scan, under a read-only identity in a real deployment.
