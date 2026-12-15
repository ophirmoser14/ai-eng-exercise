# Verification

How each requirement is shown to work. Evidence is a test (`file::test`, under `tests/`), a CI job, or a command you can run. Numbers below were produced by the code at the commit that added this file; the commands at the end reproduce them.

## Requirements and evidence

| Requirement (from `docs/plan.md`) | Evidence |
| --- | --- |
| Effective classification follows lineage across several hops and several sources, never upstream | `test_lineage::test_label_propagates_across_several_hops`, `test_lineage::test_effective_level_is_the_highest_of_several_sources`, `test_lineage::test_propagation_does_not_flow_upstream` |
| A lineage cycle stops the run and names the loop | `test_lineage::test_cycle_stops_the_run_and_names_the_columns`, `test_lineage::test_cycle_in_input_files_is_reported` |
| R1 leakage, with severity steps and the lineage path as evidence | `test_answer_key::test_evidence_matches_the_key` (every `lineage_path`), `test_rules::test_r1_gap_of_one_is_not_stepped_up_and_gap_of_two_is`, the `test_lineage::test_origin_*` tests |
| R2 over-privilege against the effective level, every access path, leak-caused exposure flagged and linked to its R1 finding | `test_answer_key::test_leak_caused_r2_findings_link_to_their_r1_findings`, `test_rules::test_r2_below_declared_level_is_not_caused_by_leakage_even_if_the_dataset_leaks`, `test_rules::test_access_through_two_roles_and_directly_is_one_finding_listing_every_path` |
| R3 dormant access, window inclusive at both ends, later events and grants ignored | `test_rules::test_r3_window_boundaries`, `test_rules::test_grant_dated_after_as_of_gives_no_access`, the answer key's day-89 and day-90 clean cases |
| R4 sensitive content under a lower label, counts never values, coverage reported | `tests/test_r4.py` (31 test cases), including `test_r4::test_reports_and_output_hold_no_sampled_value` and `test_r4::test_without_samples_r4_is_reported_as_not_run` |
| Every planted issue found, with its severity and evidence, and nothing else | `test_answer_key::test_every_planted_issue_is_found_and_nothing_else`, `test_answer_key::test_severity_matches_the_key`, `test_answer_key::test_evidence_matches_the_key`, `test_answer_key::test_no_known_clean_case_fires` |
| Deterministic: same inputs, same findings, IDs and bytes | `test_answer_key::test_separate_processes_with_different_hash_seeds_give_identical_findings` (8 seeds), `test_report::test_reports_are_byte_identical_across_processes_and_hash_seeds`, `test_rules::test_finding_id_depends_only_on_rule_and_subject` |
| Inputs validated; every error listed; exit 2 | `test_loader::test_every_error_is_reported_together`, `test_loader::test_invalid_rows_are_rejected`, `test_cli::test_scan_fails_with_exit_code_2_on_invalid_inputs` |
| JSON and HTML reports with evidence, remediation and a run manifest (version, settings, input hashes) | `test_report::test_json_report_has_every_finding_with_evidence_and_remediation`, `test_report::test_manifest_records_version_config_as_of_and_input_hashes`, `test_report::test_manifest_hashes_the_bytes_that_were_parsed_not_a_later_read` |
| Audit log: any edit, deletion, insertion or reordering detected; a saved head hash detects truncation or rewriting | `tests/test_audit.py`, including `test_audit::test_edit_with_recomputed_hash_is_caught_by_the_next_entry` and `test_audit::test_contains_fails_when_the_log_is_rewritten_from_scratch` |
| Triage and the gate: changed evidence reopens a decision, decisions lapse, exit codes, a broken log stops the scan | `tests/test_triage.py`, including `test_triage::test_changed_evidence_reopens_a_decision_as_needs_review`, `test_triage::test_decision_lapses_after_its_review_by_date_against_the_as_of_date`, `test_triage::test_dormant_access_decision_survives_a_later_as_of_date`, `test_triage::test_broken_log_stops_the_scan_with_exit_3_and_writes_no_report` |
| Label suggester: off by default, output validated, never gated, scored against the key | `tests/test_suggester.py`, including `test_suggester::test_suggestions_change_neither_findings_nor_the_gate` and `test_suggester::test_stub_is_scored_against_the_answer_key` |
| Works offline: no code or test reaches the network | Every test runs with name lookups and outbound connections blocked (`no_network` in `tests/conftest.py`); `tests/test_offline.py` shows the guard blocks lookups, connections and HTTP requests |
| Supply chain: hash-locked install, dependency audit, secret scan | CI jobs `test`, `dependency-audit`, `secret-scan` (ADR 0008) |
| Security controls against misuse | [`docs/threat-model.md`](docs/threat-model.md): each misuse case with its control and evidence |

## Answer-key score

The answer key (`data/sample/expected_findings.yaml`) was written before the rules it tests and is exhaustive: any finding not in it is a false positive. Clean cases are look-alikes that must not fire.

| Rule | Planted issues found | False positives | Severity correct | Clean cases (none fired) |
| --- | --- | --- | --- | --- |
| R1 Classification leakage | 5 of 5 | 0 | 5 of 5 | 8 |
| R2 Over-privileged access | 8 of 8 | 0 | 8 of 8 | 5 |
| R3 Dormant privileged access | 3 of 3 | 0 | 3 of 3 | 6 |
| R4 Sensitive content under a lower label | 2 of 2 | 0 | 2 of 2 | 5 |

Evidence fields (lineage paths, access paths, leak flags, last access, detections) match the key for all 18 findings. The label suggester stub makes 2 of the 3 suggestions in the key, with no false positives; it misses `raw_support_tickets.notes`, which has no tell-tale name and which R4 catches from values.

These scores show the rules match their specification on this data. Because the rules and the data were designed together, they do not show how the rules perform on a real platform.

## Tests that were broken on purpose

A test suite that passes proves little unless it fails when the code is wrong. During the build, each deliberate bug below was introduced by hand, the suite was run, and the change was reverted. Every one made at least one test fail; where a bug first slipped through, the test that was added is named. These were manual checks and are not scripted in the repository, so this table records what was done rather than something you can rerun; a mutation-testing tool would be the way to make it repeatable.

| Area | Deliberate bug | Caught by |
| --- | --- | --- |
| Answer key (session 2) | A brute-force cross-check that let the last source win, excluded day 90, or fired on any label mismatch | Each disagreed with the hand-derived key |
| Lineage and R1–R3 (session 3) | Wrong depth definition; reversed tie-break; R2 or R3 on the declared level; day 90 excluded; future events counted; no R1 step-up; unsorted access paths | Lineage, rule and answer-key tests |
| R2 leak flag (session 3) | Flag set on any leak, not only when the leak causes the exposure | First slipped through; caught after the `mart_collections` case was added to the key |
| Reports (session 4) | Timestamp or absolute path in a report; autoescape off; remediation marked safe | Report tests |
| Audit and triage (session 4) | Each chain check removed in turn; append lock removed (concurrency test failed 3 of 3 runs); shared read lock removed; `--contains` always passing; fingerprint check off; expiry off by one day; needs-review or expired left out of the gate; unknown decisions accepted; one-year cap removed | Audit and triage tests |
| R4 (session 5) | Compare with the declared level; fire on one match; strict "more than half"; minimum samples off; blanks counted; placeholders allowed; whole digit runs only; no step-up; a full value in evidence; values in the printed platform; repeats counted; R4 always "ran"; thin columns counted by raw rows | R4 and answer-key tests |
| R4 evidence (session 5) | A masked value (`*****` and last four digits) in evidence | First slipped through; caught after `test_r4::test_r4_findings_carry_only_counts_never_a_masked_or_partial_value` was added |
| Suggester (session 5) | Unknown columns accepted; labels case-insensitive; reasons unchecked; control characters allowed; duplicates or conflicting labels kept; exceptions passed through; substring keyword match; filter on the declared level; no or off-by-one size cap; suggestions counted as findings | Suggester tests |
| Suggester input (session 5) | Shown the declared label instead of the effective one | First slipped through; caught after the label check in `test_suggester::test_suggester_sees_names_and_labels_but_never_sampled_values` |
| Supply chain (session 5) | A known-vulnerable Jinja pin; a planted fake token in a throwaway copy; `pyproject.toml` and the lock out of step; a version below the range | pip-audit, gitleaks and `pip check` each exited 1 |
| Repository (session 5) | The audit-log rule removed from `.gitignore` | `test_repo_hygiene::test_reports_and_audit_logs_are_ignored_by_git` |
| Offline (session 5) | The network guard switched off; a name lookup planted in the loader | `tests/test_offline.py` (3 of 4 failed); with the planted lookup, 119 tests failed or errored |

## Found after the build

A review of the finished repository found one bug the suite missed: an accepted R3 (dormant access) decision showed as `needs review` on any scan with a later as-of date, because R3's evidence holds the as-of date and window start and the decision fingerprint hashed all evidence. In a daily pipeline the gate could never pass once an R3 finding existed. The expiry test used only an R1 finding, so nothing moved the as-of date under an R3 decision. Fixed by leaving those run-context fields out of the fingerprint (ADR 0005); `test_triage::test_dormant_access_decision_survives_a_later_as_of_date` fails without the fix.

## Reproduce it

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest                                  # all tests, including the answer-key score
pytest tests/test_answer_key.py -v      # the answer-key tests on their own
govscan scan data/sample                # 18 findings: R1 5, R2 8, R3 3, R4 2
ruff check . && ruff format --check .
```

CI runs the same tests on every push from the hash-locked install, plus the dependency audit and secret scan: see the repository's Actions tab.
