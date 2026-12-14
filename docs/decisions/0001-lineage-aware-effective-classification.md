# 0001 Detect governance risk through lineage-aware effective classification

**Status:** Accepted

## Context

The exercise asks for a thin vertical slice that would be credible inside a regulated enterprise. Data governance risk (who can read sensitive data, and whether it is labelled correctly) is a recurring audit concern for banks. Common checks treat labels and access separately: one asks whether labels are right, the other whether access matches labels.

## Decision

Compute each column's effective classification by propagating declared labels through column-level lineage, and evaluate access against the effective level rather than the declared one. Report leakage (R1) and the access exposure it causes (R2) as linked findings.

## Alternatives considered

- **Separate label and access checks.** Simpler, but misses the case where a wrong label silently widens access, which is the highest-impact risk in scope.
- **Other problem areas** (experiment readout service, governed metrics Q&A, complaint triage, AI use-case intake). Set aside in favour of a problem closer to a bank's audit priorities, with outputs that can be verified against a planted answer key.

## Consequences

- Needs column-level lineage as input and a cycle check.
- Propagation is conservative: any upstream sensitive column raises the downstream label, so masking or aggregation that legitimately lowers sensitivity will show as a finding for a human to dismiss. This is stated as a limitation.
