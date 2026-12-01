# ADR-0068: Validate approved MCP input schemas before dispatch

**Status**: Implemented locally; review pending
**Date**: 2026-11-30

## Context

The hosted adapter checked the approved schema digest but could forward arguments that violated that schema. The [MCP schema dialect specification](https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/specification/2025-11-25/basic/index.mdx) defines Draft 2020-12 as the default. Exact request signing alone does not establish that a request satisfies the tool contract.

## Decision

Compile the pinned schema at connection and validate each captured argument object after rechecking the advertised schema and before tools/call. Support the MCP default Draft 2020-12 and explicit Draft 7. Reject unsupported dialects, unresolved external references and unknown schema keywords. Use explicit pinned Ajv and ajv-formats dependencies in the optional adapter. Disable coercion, defaults and property removal. Capture settings and requests before asynchronous operations so validation and dispatch use the same JSON values.

## Alternatives

Depending on downstream validation leaves the gateway contract unenforced. Transforming arguments would change the signed request. Supporting every JSON Schema dialect without dedicated validation would overstate compatibility.

## Consequences

Invalid arguments fail before downstream dispatch. Valid requests retain their exact values. Custom dialects and extension keywords require explicit future support. Schema authors remain trusted configuration inputs; this change does not establish runtime execution truth or universal integration compatibility.

## Validation

The same adversarial HTTP fixture sends missing, wrong-type, empty and extra fields to both predecessor and candidate. The predecessor dispatches invalid input and fails the rejection assertion. The candidate refuses every invalid input with zero calls. Additional real SDK fixtures exercise Draft 2020-12 composition, unevaluated properties and tuple bounds, and Draft 7 local references, email formats and required fields with defaults. Accepted requests arrive unchanged. Existing interruption recovery and receipt binding checks remain required.
