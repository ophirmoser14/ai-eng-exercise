# 0005 Triage gate: decisions tied to evidence, with expiry

**Status:** Accepted

## Context

A reviewer accepts or dismisses each finding (constitution principle 2). For the scan to be usable as a pipeline gate, its exit code should reflect whether every finding has had a human decision, not just whether findings exist. That creates a loophole unless decisions are bounded: a finding's ID depends only on its rule and subject, so a dismissal made today would silently cover the same finding next month with new evidence (a second access path, a higher severity), and a decision would last forever.

## Decision

- **Statuses.** Each finding is `untriaged`, `accepted`, `dismissed`, `needs review` or `expired`, from the latest decision for its ID in the audit log. Earlier decisions stay in the log as history. Decisions for findings that no longer fire are reported as resolved and do not affect the gate.
- **Decisions are tied to evidence.** Each decision records a fingerprint: a hash of the finding's rule, subject, severity and evidence (not its wording). If the current fingerprint differs, the finding is `needs review`. Evidence fields that describe the scan rather than the finding (R3's as-of date and dormancy window start) are left out of the hash, so running the scan on a later date does not reopen a decision; expiry handles time.
- **Decisions expire.** Each decision has a review-by date, by default 90 days after the scan's as-of date, at most 365 days after it, for both accept and dismiss. It applies through that date; once the scan's as-of date is later, the finding is `expired`. Expiry uses the as-of date, never the wall clock (principle 4).
- **Accept means acknowledged risk.** An accepted finding is a real risk its owner has acknowledged until the review-by date, like a risk-register entry. It passes the gate; dismissed findings pass too.
- **Gate.** `govscan scan --fail-on untriaged` (default) exits 1 if any finding is `untriaged`, `needs review` or `expired`; `--fail-on any` exits 1 on any finding; `--fail-on none` never does. Exit 2 is bad input, exit 3 an audit log that fails verification or holds a malformed entry. A broken log stops the scan and no report is written: it never falls back to "no decisions" or trusts the log. A log path that does not exist yet means no decisions.
- **Triage re-scans.** `govscan triage` runs the scan on the inputs and refuses an ID that is not in it, so a decision always matches current evidence and never depends on a report file someone could edit. A reason of at least 10 characters and a reviewer name are required; the OS user is recorded alongside.

The 90-day default and one-year cap are policy values for this slice, fixed in code like severity (ADR 0004). A real deployment would set them by policy.

## Alternatives considered

- **Exit 1 whenever findings exist.** Simple and familiar, but the pipeline never passes after review, so people learn to ignore it.
- **Decisions without fingerprints.** The stable ID would let an old decision cover new, worse evidence.
- **Accepted findings keep failing until fixed.** Stricter, but keeps pipelines red for the whole remediation period, which encourages workarounds.
- **Only accepted risks expire.** A dismissal of a false positive does not go stale on its own, and the fingerprint already catches changed evidence, but a wrong dismissal would never get a second look.

## Consequences

- The scan's result depends on the inputs and the audit log; the report records the log's head hash so the result can be reproduced.
- Reviewer identity is self-asserted (name and OS user); govscan has no authentication. Four-eyes approval (a second reviewer for high-severity dismissals) is a natural next control and is out of scope.
- The reason is free text written by a person. It is escaped in the HTML report, but govscan cannot stop a reviewer typing a data value into it; reviewers should describe, not quote.
