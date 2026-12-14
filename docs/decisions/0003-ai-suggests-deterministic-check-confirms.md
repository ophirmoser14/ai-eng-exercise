# 0003 Any AI component suggests; a deterministic check or a human confirms

**Status:** Accepted (applies to stretch item R4)

## Context

Unlabelled columns holding sensitive values are a real risk (R4, stretch). A language model can suggest labels from column names and sampled values, but its output is not reliable enough to act on alone, and sending sampled values to an external model is itself a data-handling risk.

## Decision

If built, the AI label suggester sits behind an interface with an offline stub as the default. Its suggestions become findings only when a deterministic detector (pattern plus checksum, e.g. Luhn, TFN check digit) agrees, or are shown as unconfirmed suggestions for human review. Sampled values are masked before they leave the process, and the real model path is opt-in by configuration.

## Alternatives considered

- **No AI in the product.** Valid, and the fallback if time runs short; the core rules do not depend on AI.
- **AI-written finding explanations.** Adds readability but little risk detection, and needs its own grounding check.

## Consequences

- Tests and CI use the stub only, so they stay offline and deterministic.
- The suggester's accuracy is measured against the answer key, not asserted.
