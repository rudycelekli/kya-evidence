# ADR-0071: Bound hosted MCP HTTP response resources

**Status**: Implemented locally; review pending
**Date**: 2026-11-30

## Context

The optional hosted adapter pins its HTTPS endpoint and RPC timeouts, but the SDK buffers JSON and error responses and parses SSE from unbounded HTTP bodies. A local SDK fixture accepted a 2 MiB tool text response. The canonical JSON limit applies after SDK parsing and cannot bound that earlier buffering. This is an availability boundary, not evidence of an observed production outage.

## Decision

Wrap the existing pinned fetch with a streamed decoded-body budget of 1 MiB per HTTP response and a 30-second deadline covering headers and body. Check advertised Content-Length early and count actual chunk bytes independently. Apply the same boundary to JSON, SSE and error bodies. Cancel the upstream reader and abort the fetch on overflow or deadline. Propagate caller cancellation, release timers and listeners on completion, and cancel late responses from custom fetch implementations that ignore abort. Preserve session and content headers and accepted response bytes. Do not retry a failed tool invocation.

## Alternatives

A Content-Length-only check misses chunked, compressed and falsely labelled responses. Checking the parsed result happens after buffering. An RPC deadline alone does not establish a response-size budget. Unlimited SSE sessions are outside this bounded single-call pilot; long-lived production subscriptions need a separate per-event and connection policy.

## Consequences

Oversized discovery fails before dispatch. Oversized tool responses fail after a possible downstream effect, so their durable delivery outcome remains unresolved until normal receipt reconciliation. The 1 MiB bound includes the entire JSON-RPC envelope; integrations requiring larger results need an explicit profile decision. The deadline also bounds standalone SSE streams. The wrapper bounds retained decoded chunks but cannot prevent the runtime or upstream transport allocating one incoming chunk. Schema compilation CPU and application-level quotas remain separate risks.

## Validation

Run identical real SDK HTTP fixtures against the predecessor and candidate. The predecessor accepts oversized discovery and tool output and fails both refusal assertions. The candidate rejects both; the oversized tool output fixture records exactly one invocation. Separate tests cover chunked JSON, SSE and error bodies, lying lengths, exact UTF-8 bytes at the limit, oversized declared lengths, stalled headers and bodies, late responses and caller/consumer cancellation. Existing signed receipt and process-interruption tests verify recovery without resending.
