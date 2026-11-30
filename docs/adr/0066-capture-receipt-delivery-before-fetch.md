# ADR-0066: Capture the receipt delivery binding before asynchronous fetch

**Status**: Implemented locally; review pending
**Date**: 2026-11-30

## Context

The downstream receipt adapter read the original operation ID and request digest before fetching a receipt, but passed the caller-owned delivery object to verification after the asynchronous fetch. Changing that object while the fetch was pending could reject an authentic receipt for the original request or admit a receipt for substituted request data.

## Decision

Capture the complete delivery as strict canonical JSON before reading fields or starting a receipt request. Use only the captured delivery for route checks, request construction and receipt verification. The standalone receipt verifier also captures delivery input before reading its fields. Existing extra JSON delivery metadata remains supported. Accessors are refused without invoking them.

## Alternatives

Capturing individual fields after the await leaves caller-owned values mutable. Freezing the caller object mutates user-owned state and does not capture accessor or Proxy behavior.

## Consequences

A receipt lookup is bound to the delivery committed at invocation. Callers can mutate their objects afterward without changing verification. The existing registry, signature, terminal-outcome and request binding rules remain in force.

## Validation

Three deterministic controls fail against the predecessor and pass against the candidate. A valid original receipt survives caller mutation, a signed receipt for the substituted request is refused, and executable delivery fields are rejected without invocation. The hosted interruption and recovery exercise remains a separate regression.
