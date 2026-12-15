# 0007 Label suggester: an interface, an offline stub, and suggestions that are not findings

**Status:** Accepted (refines ADR 0003)

## Context

ADR 0003 allows an AI label suggester if it suggests and something else confirms. Stretch item 2 builds it. The open questions were what the suggester may see, how its output is trusted, where suggestions appear, and how a real model would be added without breaking the offline, one-command principle (14).

## Decision

- **Interface.** A suggester takes a list of columns (dataset, column name, current effective label) and the allowed labels, and returns raw suggestions: column, label, reason. Any implementation fits: the shipped keyword stub, a test double, or a future model adapter.
- **It sees names and labels only.** No sampled values, masked or not, are passed in. This is stricter than ADR 0003 needs, and the R4 detectors already cover what value shapes would show.
- **Its output is untrusted (principle 10).** Each raw suggestion is validated: the column must be one it was asked about, the label must be one of the allowed labels, and the reason must be text of at most 200 characters with no control characters. Anything else is dropped and counted in the report. If valid suggestions for one column disagree on the label, all of them are dropped, since keeping the first would make the result depend on the order of the suggester's output (principle 4); repeats of the same label keep one. A response with more than 10 items per column asked about is treated as malformed. A suggestion is kept only when its label is above the column's effective classification.
- **Suggestions are not findings.** They appear in their own report section, marked as AI-generated and unconfirmed. They have no ID, are not triaged and do not affect the gate. A suggestion for a column R4 also flags is shown as confirmed by that finding, with its ID; confirmation by a human means triaging the R4 finding or relabelling.
- **Off by default.** `govscan scan --suggest-labels stub` turns it on; the run manifest records which suggester ran, or none.
- **The stub** matches whole words in column names (`tfn`, `card`, `account_number` to RESTRICTED; `full_name`, `dob`, `email`, `phone`, `address` to CONFIDENTIAL). It is deterministic and calls nothing. It is named as a stub everywhere it appears: no model is called in this repository.
- **Measured, not asserted.** The answer key lists the columns whose label is truly too low, and look-alikes that must not be suggested. A test reports the suggester's hits, misses and false positives against it, so a real model can be scored by the same test.

## Alternatives considered

- **Suggestions as gated findings.** Stricter, but unconfirmed AI output could then block a pipeline (principle 2).
- **Passing value shapes ("9 digits") to the suggester.** Slightly better suggestions, but shapes are information about values, and the detectors already use them deterministically.
- **Building a model adapter now.** It would need a network dependency, an API key and live calls, against principle 14, and could not be tested offline. It is left as the extension point: a class implementing the interface, behind its own ADR, sending names only.

## Consequences

- The shipped suggester finds only what column names reveal. On the sample data it misses `raw_support_tickets.notes`, which R4 catches from values: the two are complementary.
- Column and dataset names are metadata, but can be sensitive in themselves (a project or acquisition name). A model adapter that sends them outside the organisation needs the same data-handling approval as any other transfer; that belongs in its own ADR.
- A model adapter must enforce its own timeout: the scan catches a suggester's errors but cannot interrupt one that hangs.
- Column names are untrusted text, and sending them to a model makes them a prompt-injection route. The loader limits names to `A-Za-z0-9_-`, which leaves no room for spaces or punctuation, and the output validation above bounds what a manipulated model could return.
- The report schema gains a `suggestions` section and a `label_suggester` manifest field; both are additions.
