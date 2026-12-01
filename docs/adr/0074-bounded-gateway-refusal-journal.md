# ADR-0074: Keep a bounded metadata-only gateway refusal journal

**Status**: Implemented locally; review pending
**Date**: 2026-11-30

## Context

The gateway durably recorded accepted actions and unresolved deliveries, while rejected authorization attempts left no durable operator record. Persisting raw rejected proofs, arguments or identity claims would expose sensitive inputs and permit unbounded attacker-controlled storage.

## Decision

Add a separate refusal journal enabled by default. Each row contains only a generated non-reusing integer event ID, trusted UTC timestamp and fixed validation-stage code. No input identifier, hash, token, raw message, argument or claim is retained. Stage codes are assigned by the gateway at validation boundaries, not inferred by parsing error messages. Accepted delivery and downstream failures stay outside this guard.

Retain at most 1,000 rows for 24 hours and append at most 120 rows per one-minute window by default. Trusted operator settings can select bounded alternatives. SQLite transactions share the append budget across connections and restarts; retention is pruned lazily on journal operations. Persist a clock watermark and refuse journal writes/reads after rollback. Preserve authenticated disabling Passport heads through their existing committed transaction.

Rethrow the exact original refusal, including frozen errors and primitive values, when journal storage is unavailable or rate limited. Connection-local weak error correlation exposes the reason, event ID and recording status without modifying exceptions. Primitive thrown values have no per-error correlation; operator status exposes since-open recorded, rate-limited and unavailable counters. Durable operator pagination uses generated IDs, never caller-controlled correlation fields.

## Alternatives

Raw-input journals and unkeyed input hashes increase disclosure and correlation risk. Message parsing gives unstable codes. Replacing failures with logging exceptions hides the original refusal. Journaling downstream timeouts as authorization denials misstates delivery uncertainty. Disabling forwarding checks when storage fails would be fail-open behavior.

## Consequences

Operators can inspect bounded denial metadata and correlate caught error objects while the gateway connection remains open. This is not complete forensic request reconstruction. Since-open status counters and weak correlations reset on reopen; the append budget and retained event rows are durable. Row caps and retention do not cap total SQLite disk usage, WAL size, lock contention, or securely erase database pages. Application ingress rate limits, backup retention and physical storage policy remain operator responsibilities. Hosts sharing a database must use the same trusted policy. The host must protect the operator API; no network endpoint is introduced.

## Validation

Frozen refusal cases fail the predecessor and pass the candidate. Tests cover metadata-only persistence across reopen, original immutable and primitive exceptions, injected storage failure, denied request non-consumption, replay refusal, retention, non-reusing event IDs, durable append budgets and concurrent processes. An unsafe mutation retaining an extra row is detected by the same frozen row-cap assertion. Existing Passport rollback pins, dispatch cancellation and unknown-delivery tests remain required.

The reproducible `node scripts/gateway-authority-mutations.mjs` campaign runs these new refusal and chain controls in isolated copies and is required by CI on every Node/platform job. It admits only complete baseline and candidate TAP populations through the existing mutation-result grader.
