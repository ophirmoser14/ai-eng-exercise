# Threat model

What could go wrong with govscan itself, what stops it, and the evidence that the control works. Built from the constitution and ADRs 0001–0008; evidence names a test (`file::test`) or a CI job. Out of scope: the data platform being scanned, and how its metadata is exported.

## Assets

| Asset | Why it matters |
| --- | --- |
| Inputs (catalogue, lineage, grants, access log) | Untrusted files; a wrong or crafted input gives a wrong answer that looks right |
| Sampled values (`samples.csv`) | The only real data values govscan touches: TFNs, card numbers |
| Reports (`findings.json`, `report.html`) | A map of where data is exposed; Confidential |
| Audit log | The record of who accepted which risk and why; the gate trusts it |
| Answer key (`expected_findings.yaml`) | The truth every rule is tested against; if it bends, passing tests prove nothing |
| Build and CI | Dependencies and workflow run with the repository's token |

## Misuse cases

| # | Misuse case | Control | Evidence |
| --- | --- | --- | --- |
| 1 | Input text (an owner, a reviewer's reason, a suggester's reason) injects markup or script into the HTML report | Names limited to `A-Za-z0-9_-`; Jinja autoescape always on; a content security policy that blocks scripts and external loads | `test_report::test_html_escapes_input_text_so_it_cannot_inject_markup`, `test_report::test_html_loads_nothing_and_runs_nothing`, `test_triage::test_html_shows_status_and_escapes_the_reviewers_reason`, `test_suggester::test_suggester_reason_is_escaped_in_the_html` |
| 2 | A crafted YAML file runs code when loaded | `yaml.safe_load` only; nothing from inputs is evaluated | `test_loader::test_invalid_config_is_rejected` (a `!!python/object` payload) |
| 3 | Malformed or inconsistent inputs give a quietly wrong, clean-looking scan | Every input validated; any error stops the run with exit 2 and lists all problems; lineage cycles rejected | `test_loader::test_every_error_is_reported_together`, `test_loader::test_invalid_rows_are_rejected`, `test_lineage::test_cycle_stops_the_run_and_names_the_columns` |
| 4 | Sampled values leak into a report, the terminal, an error message or a traceback | R4 evidence holds counts only, never a value, masked or not; values left out of the platform's printed form and out of error messages | `test_r4::test_reports_and_output_hold_no_sampled_value`, `test_r4::test_r4_findings_carry_only_counts_never_a_masked_or_partial_value`, `test_r4::test_sampling_limits_are_enforced_without_echoing_the_value`, `test_r4::test_platform_printed_form_holds_no_sampled_values` |
| 5 | A report is read by someone it was not meant for, or committed | Reports written owner-only (0600); output folder and logs gitignored; Confidential banner | `test_report::test_report_is_readable_by_its_owner_only_even_when_overwriting`, `test_repo_hygiene::test_reports_and_audit_logs_are_ignored_by_git`, `test_report::test_scan_says_where_the_reports_went_and_that_it_is_confidential` |
| 6 | Someone edits, deletes, inserts or reorders audit entries to change a decision | Hash-chained log; `govscan audit verify`; the scan verifies before use and stops with exit 3 on a broken log | `test_audit::test_editing_any_field_of_any_entry_is_detected` and the delete, insert and reorder tests; `test_triage::test_broken_log_stops_the_scan_with_exit_3_and_writes_no_report` |
| 7 | The log is cut short or rewritten from scratch, which a chain alone cannot show | `audit verify --contains` with a head hash kept elsewhere | `test_audit::test_contains_passes_as_the_log_grows_and_fails_after_truncation`, `test_audit::test_contains_fails_when_the_log_is_rewritten_from_scratch` |
| 8 | An old decision silently covers new, worse evidence, or lasts forever | Decisions carry an evidence fingerprint and a review-by date (at most a year) | `test_triage::test_changed_evidence_reopens_a_decision_as_needs_review`, `test_triage::test_decision_lapses_after_its_review_by_date_against_the_as_of_date` |
| 9 | Rubber-stamp triage: no reason, or a decision on a finding that does not exist | Reason of 10+ characters and a reviewer required; triage re-scans and refuses unknown IDs | `test_triage::test_triage_requires_a_real_reason_and_reviewer`, `test_triage::test_triage_refuses_an_id_not_in_the_current_scan_and_writes_nothing` |
| 10 | A check that did not run is read as a clean result | An empty report says it does not mean compliant; R4 reported as not run when it did not run; columns too thin to judge listed | `test_cli::test_scan_with_no_findings_says_that_is_not_compliance`, `test_r4::test_without_samples_r4_is_reported_as_not_run`, `test_r4::test_columns_with_too_few_distinct_samples_are_listed` |
| 11 | A label suggester (or a model behind it, through prompt injection in column names) returns false, hostile or runaway output | Sees names and labels only; output validated (columns, labels, reasons, conflicts, size); suggestions never become findings or affect the gate; off by default | `test_suggester::test_malformed_suggestions_are_dropped_and_counted`, `test_suggester::test_conflicting_labels_for_a_column_are_all_dropped`, `test_suggester::test_a_runaway_response_is_treated_as_malformed`, `test_suggester::test_suggestions_change_neither_findings_nor_the_gate` |
| 12 | A poisoned or vulnerable dependency, or a build tool fetched unchecked | Every package and setuptools installed from a SHA-256-locked file, the package built with no index; `pip check` against ranges; `pip-audit` on every push and weekly; Dependabot proposals reviewed before merge | `test` and `dependency-audit` CI jobs (ADR 0008) |
| 13 | A secret is committed, or a CI step misuses the workflow token | gitleaks over the whole history, pinned by checksum, plus GitHub push protection; read-only token not kept on disk; actions pinned to commits | `secret-scan` CI job; `.github/workflows/ci.yml` |
| 14 | An AI coding agent edits the answer key, weakens or deletes a test, or disables a lint rule to get a pass, or overclaims in the docs | `AGENTS.md` forbids these edits; the answer key changes only with human approval, each change logged with its reason; every commit is reviewed and approved by a human before it is made (principle 12); rules and detectors are broken on purpose to show the tests catch it | The change log at the top of `data/sample/expected_findings.yaml` and the commit history. This is process evidence, not a test: it relies on the human reviewing every change |

## Accepted risks

- **Reviewer identity is self-asserted** (a name plus the OS user) and decisions are unsigned: govscan has no authentication or keys. Four-eyes approval for high-severity decisions is the natural next control.
- **A stale report survives a failed scan.** Exit codes 2 and 3 write no new report, but an earlier one stays in `out/` and could be mistaken for current; its manifest gives its as-of date and input hashes.
- **The reason field is free text** and could hold a data value. It is length-capped and escaped, not inspected.
- **Garbage in, garbage out.** If the exported metadata is wrong, findings are wrong; the manifest records exactly which inputs were scanned.
- **R4 sees only what was sampled**, with two detectors for Australian identifiers.
- **Reports are protected by file permissions only**, not encrypted at rest.
- **No limit on input size** apart from `samples.csv` and Python's 128 KB per CSV field. A very large export makes a scan slow, not wrong (lineage is walked with loops, not recursion), and inputs come from the operator's own platform.
- **Triage needs POSIX file locking** (macOS, Linux); it refuses to write elsewhere rather than risk a forked log.
