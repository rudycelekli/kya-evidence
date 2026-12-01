# ADR-0075: Verify checkpoint continuity from an explicit anchor

**Status**: Implemented locally; review pending
**Date**: 2026-11-30

## Context

The existing lookup policy authenticates a complete fixed witness set and refuses an older epoch or a conflicting equal epoch. It permits any higher signed epoch without requiring intermediate predecessor links. That policy relies on continuously operated trusted witnesses. A remote materializer needs an explicit cryptographic checkpoint ancestry check from its configured bootstrap or persisted pin before advancing authority.

## Decision

Add opt-in `verifyRegistryCheckpointChain` and `verifyWitnessedLookupChain` functions. A chain contains one to 64 signed checkpoint and endorsement packets. Its first packet must be the exact pinned checkpoint statement. Every subsequent epoch advances by one and its predecessor digest must equal the previously verified checkpoint digest. Issuance times strictly increase from the authenticated anchor and cannot be in the future. Each packet carries valid origin and complete distinct witness signatures under one fixed roster. Historical packets may be expired: validate their signed validity interval at their issuance time. The final packet must be fresh at the caller's current time.

Capture trusted policy before visiting untrusted packet objects. The combined lookup function also captures the approved query and proof before visiting the chain, then verifies membership or absence against the returned final root. Reject executable fields, unknown policy fields, excessive chain length, gaps, forks and incomplete endorsements. Existing byte/depth limits also apply. Preserve the legacy lookup API and its quorum-trust policy.

## Alternatives

An epoch comparison alone does not establish ancestry. Starting at anchor plus one omits the anchor's authenticated issuance time. Capturing trusted configuration after untrusted objects permits proxy traps to replace the trust policy. Fetching missing links implicitly would introduce network behavior and authority choices into a pure verifier.

## Consequences

Remote integration has a bounded continuity primitive with proof-to-final-root binding. The caller must obtain an approved anchor, retain pins durably and enforce its refresh policy. This helper performs no networking, materialization or gateway authorization. Checkpoint hash links do not independently establish append-only global index contents, operator independence or truthful execution. Roster and origin-key migration require separately authenticated handoff policies; this fixed-roster helper does not infer them. The existing public lookup corpus remains unchanged and does not certify the new opt-in policy.

## Validation

Identical signed packets demonstrate that the legacy higher-epoch policy accepts a disconnected final checkpoint while the new chain rejects it. Valid archival links reach a fresh final lookup. Tests cover exact anchor replay, missing anchors, epoch gaps and wrong predecessors, expired final packets, backward and future issuance, all intermediate signatures, duplicate and missing witnesses, wrong-root lookup proofs, zero/64/65 link boundaries and repeated or reordered links. Proxy regressions attempt to replace origin/witness/anchor policy and the approved query during packet capture. Unsafe final-only and capture-order mutations must fail the frozen adversarial cases. Existing registry and witness tests remain required.

The reproducible `node scripts/gateway-authority-mutations.mjs` campaign runs these new refusal and chain controls in isolated copies and is required by CI on every Node/platform job. It admits only complete baseline and candidate TAP populations through the existing mutation-result grader.
