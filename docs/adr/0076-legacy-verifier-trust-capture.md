# ADR-0076: Capture legacy verifier authority before untrusted packets

**Status**: Implemented locally; review pending
**Date**: 2026-12-01

## Context

The established endorsement verifier captured witness policy after canonicalizing a signed packet. A JavaScript Proxy trap could replace caller-owned witness keys during that operation. The combined lookup verifier also read its requested query after packet verification, allowing a packet trap to substitute a different lookup with a valid proof. These are in-process object boundary failures; ordinary parsed JSON has no executable traps.

## Decision

Detach endorsement trust before visiting signed packets. In the combined legacy lookup, capture trust, query and proof before signed packets or endorsements. Use only those snapshots. Preserve the higher-epoch quorum policy; strict ancestry remains the opt-in ADR-0075 API.

## Alternatives

Requiring callers to freeze all reachable objects distributes a fragile security obligation to every integrator. Deprecation leaves existing consumers exposed. Changing ancestry semantics is a separate compatibility decision.

## Consequences

Packet traps can still execute and mutate caller-owned objects, but cannot replace captured witness policy or the approved lookup. This does not establish remote gateway freshness, operator independence or truthful effects. Policy must originate from an approved source.

## Validation

Two unchanged adversarial tests fail on the baseline and pass after the fix: an approved-origin checkpoint with attacker witness signatures, and a valid proof for a substituted fingerprint query. Existing tests remain required. Isolated mutations remove the legacy trust snapshot and restore mutable lookup use; each must fail assertions in the same complete test population.
