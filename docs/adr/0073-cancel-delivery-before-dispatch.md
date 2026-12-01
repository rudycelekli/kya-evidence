# ADR-0073: Cancel accepted MCP deliveries before dispatch

**Status**: Implemented locally; review pending
**Date**: 2026-11-30

## Context

ADR-0057 commits acceptance before the dispatch claim. A crash between those commits leaves an accepted row: its proof is consumed but no forwarding claim exists. The operator can find the row but cannot clear it through downstream reconciliation, which applies only to dispatching and unknown outcomes.

## Decision

Expose synchronous `cancelDeliveryBeforeDispatch(operationId)` on the trusted gateway host API. In one immediate SQLite transaction, require an existing accepted row and compare-and-set it to the terminal state `cancelled-before-dispatch`. Repeating cancellation returns that same terminal record. Every other state refuses cancellation. The dispatch claim retains its accepted-to-dispatching compare-and-set. If a cancellation wins, the original invocation fails its claim before calling the forwarding adapter; if dispatch wins, cancellation fails.

A cancellation keeps its original audit and consumed challenge, has a null receipt digest, and disappears from unresolved scans. It records a local journal decision, without claiming a downstream observation or creating a downstream receipt. Reconciliation returns it unchanged. Any new action requires fresh authorization. There is no retry or dispatch path for a cancelled operation.

Migrate old delivery CHECK constraints in an immediate transaction by copying existing journal rows into the extended strict table and recreating its index. Inspect the schema under the lock to handle concurrent openers. Preserve operation IDs, challenges, states, receipt digests and linked audits. The host must take normal database backups before upgrading a deployment.

## Alternatives

Automatically dispatching an accepted row would reuse consumed authorization. Calling cancellation `confirmed-not-applied` would conflate local dispatch ownership with a trusted downstream terminal receipt. A check followed by an unconditional update can cancel work another process has already claimed.

## Consequences

Operators can close the crash-before-dispatch gap without replaying the original call. Once dispatching begins, uncertain outcomes still require an authenticated downstream observation. This mechanism assumes a shared intact SQLite journal; restoring divergent database copies does not provide distributed exactly-once execution. The library API is for a trusted host; deployments must enforce operator authorization around it.

## Validation

A child process pauses at the actual accepted-to-dispatching SQL boundary after unmodified proof verification and acceptance. Killing and reopening it leaves accepted state that can be cancelled idempotently without a receipt or new invocation. A live paused child refuses dispatch after another connection cancels. Two separate processes race cancellation against dispatch across six fresh operations; the winner determines zero or one forwarding and the loser cannot overwrite it. A completed response refuses cancellation unchanged. A legacy-table fixture migrates accepted and response-observed rows and retains their audits across restart. The predecessor fails the same frozen accepted-recovery test. An unsafe mutation that removes the state guard and cancels whichever state it reads fails the post-dispatch refusal test.
