# 0004 Fixed severity table

**Status:** Accepted

## Context

Every finding needs a severity so reviewers know what to look at first. The plan described severity only loosely ("by size of gap and effective level") and listed severity thresholds as configuration. The answer key must state the expected severity of each planted issue, so the rule has to be exact before the answer key is written.

## Decision

Severity has four ordered levels: `LOW < MEDIUM < HIGH < CRITICAL`. It is fixed in code, not configurable. A "step up" moves one level higher and never goes above `CRITICAL`.

| Rule | Base severity, by effective classification | Step up when |
| --- | --- | --- |
| R1 Classification leakage | INTERNAL: LOW; CONFIDENTIAL: MEDIUM; RESTRICTED: HIGH | the gap between declared and effective label is 2 or more levels |
| R2 Over-privileged access | INTERNAL: LOW; CONFIDENTIAL: MEDIUM; RESTRICTED: HIGH | the exposure exists only because of an R1 leak |
| R3 Dormant privileged access | CONFIDENTIAL: LOW; RESTRICTED: MEDIUM | never |

R3 sits one level below R2 because unused access is a risk that has not yet been realised, while over-privileged access is current exposure.

## Alternatives considered

- **Thresholds in `scan.yaml`.** More flexible, but the answer key would then be valid for one configuration only, and the configuration needs more validation.
- **Leave severity out of the answer key.** Quicker, but severity would go untested.

## Consequences

- A reviewer can check any finding's severity by hand against the table above.
- `scan.yaml` holds only the as-of date and the dormancy window.
- Changing the table means a new decision record and an answer-key update with a recorded reason.
