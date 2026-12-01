# ADR-0067: Capture approved pilot configuration before asynchronous setup

**Status**: Implemented locally; review pending
**Date**: 2026-11-30

## Context

The hosted runner validated caller-owned settings and execution inputs but retained those objects during asynchronous file reads, downstream connection and browser sign-in. A concurrent mutation could replace the expected OIDC subject before the login assertion was mapped to the principal. Invalid signing-key configurations were also detected after downstream setup and sign-in.

## Decision

Capture settings, execution inputs and an optional receipt profile through the existing strict canonical JSON boundary before asynchronous setup. All subsequent policy and request construction uses the captured values. Reject executable fields without invoking them. Validate Ed25519 signing-key types and distinct principal and agent fingerprints before opening gateway state, connecting downstream or starting sign-in.

## Alternatives

Rechecking mutable inputs after sign-in validates a different approval snapshot. Freezing caller-owned objects would mutate application state and leave nested input handling ambiguous. The existing canonical capture boundary preserves the established JSON interface.

## Consequences

A running pilot uses the settings approved at entry even if the caller later changes its own objects. Signing-key mistakes fail before external setup. File content and trusted adapter implementations remain operator-controlled inputs, and a hosted pilot still requires actual tenant and tool evidence.

## Validation

The normal runner fixture refuses a different subject. A second invocation mutates the original expected-subject field during downstream connection. The predecessor accepts that substituted subject and fails the frozen test. The candidate preserves the original expectation and refuses it. The fixture also refuses equal signing keys without establishing another connection and rejects an accessor without invocation.
