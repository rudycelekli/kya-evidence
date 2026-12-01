# ADR-0072: Require real calendar dates at evidence boundaries

**Status**: Implemented locally; review pending
**Date**: 2026-11-30

## Context

The holdout commitment accepted UTC strings that Date.parse normalized into a different day or hour. The viewer accepted normalized and noncanonical assessment clocks. The status ledger accepted impossible dates. These boundaries could preserve a spelling that differed from the instant being assessed.

## Decision

Require actual calendar days, including Gregorian leap-year rules, in holdout timestamps and status dates. Holdout timestamps retain their existing one-to-three fractional digit forms and require hours zero through twenty-three and seconds zero through fifty-nine. Imported assessment clocks must round-trip exactly to canonical UTC with three millisecond digits, matching generated reports. Preserve explicit caller clocks.

## Alternatives

Date.parse alone normalizes impossible dates. Broad normalization would change the evidence supplied by the caller. Restricting all holdout timestamps to one spelling would unnecessarily reject previously supported genuine instants.

## Consequences

Impossible dates and normalized neighbouring instants fail before acceptance. Real leap days remain valid. This does not establish trusted time, execution truth or outside review. The world-class ledger continues to require named external evidence for outside-dependent claims.

## Validation

Retain the PR62, PR63 and PR64 adversarial cases without changing their expected results. They cover overflowed dates, century leap-year exceptions, hour and second overflow, canonical viewer spelling and valid fractional holdout timestamps. Run identical frozen tests against the preceding sources and the candidate; the predecessor fails the new refusal assertions. Recompute review-kit counts after integration, preserving the evaluator identity change required by ADR-0069.
