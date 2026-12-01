# SQLite pairing gateway for MCP

## Inspect refusal metadata

The gateway records rejected enrollment, rotation, challenge and pre-acceptance invocation attempts in a separate metadata-only journal. Rows contain `eventId`, `occurredAt` and a fixed validation-stage `code`. They contain no caller identifiers, proof or argument hashes, token values, raw claims, or error messages. Successful acceptance and downstream delivery errors use the existing audit/delivery records.

Use the trusted-host APIs `listRefusals({ after: 0, limit: 100 })`, `refusalAudit(caughtError)` and `refusalJournalStatus()`. Error correlation is connection-local and works with the exact caught object without modifying it. Primitive thrown values have no per-error correlation. The original refusal is rethrown even when the journal is rate limited or unavailable; those outcomes are exposed in correlation/status. Operator status counters are since-open, while row storage and the shared append budget persist across restarts.

Optional `refusalJournal` settings are `maxEntries` (default 1,000, maximum 10,000), `retentionMs` (default 24 hours, maximum 30 days), and `maxPerMinute` (default 120, maximum 10,000). All values must be positive safe integers. Retention pruning happens on the next journal read or refusal attempt. Generated event IDs are not reused after pruning. A clock older than the persisted watermark makes journal storage unavailable; it never permits the rejected action.

These are row and append budgets, not a total disk, CPU or SQLite-lock quota. Deletion does not securely erase SQLite/WAL/backup pages. Deployments still need ingress controls, physical storage limits and backup retention, and hosts sharing one database must use the same trusted policy. No public operator endpoint is provided. This metadata supports operational correlation rather than complete forensic request reconstruction. See [ADR-0074](adr/0074-bounded-gateway-refusal-journal.md).

The experimental `kya-evidence/pairing/mcp-gateway` export runs on maintained Node 22 and 24 releases with `node:sqlite`. It binds an MCP tool call to a verified principal–agent pairing and commits acceptance before it forwards. Give each gateway deployment a private persistent volume and a single shared SQLite database on a local filesystem.

## Connect an MCP client

1. Configure a trusted registry keyed by server ID and case-sensitive tool name. Resolve a manifest, audience, permission, revocation lists and SHA-256 route revision. The named tool and permission must occur in the manifest. Derive the route revision from your immutable route descriptor, including the endpoint identity, tool schema and permission mapping. Resolve the same pinned route revision at forwarding time.
2. Enroll a principal with the adapter below. The gateway host authorizes access to challenge issuance using its own session policy. Maintain a trusted mapping from issuer and subject to an opaque principal ID and authorize each configured MCP route.
3. The gateway issues a 60-second challenge for `{server, tool, arguments}`. Agents hash the exact call using `mcpToolCallDigest` and sign it with `signPairedAction`. Use an explicit empty object for tools without arguments. Parse incoming JSON strictly.
4. Call `gateway.invoke(call, proof)`. The receipt includes the request hash, route revision, server ID, tool and both signer identities. The downstream callback receives the verified snapshot. A conventional connected MCP SDK client can forward via `client.callTool(request.params)`.

```js
import { openPairingGateway } from 'kya-evidence/pairing/mcp-gateway';

const gateway = openPairingGateway(databasePath, {
  authenticateIdentity,
  resolveRoute(server, tool) {
    return trustedRoutes.lookup(server, tool);
  },
  forward(server, revision, { params }) {
    return trustedRoutes.connectedClient(server, revision).callTool(params);
  },
});
```

Keep credentials, connection setup, endpoint identity checks, MCP negotiation, tool input schema enforcement, quotas and output controls in the gateway application and MCP client. The downstream operation can remain unknown if the process stops after durable acceptance or the server fails to respond. The gateway records local acceptance before forwarding and sets `downstreamResponseObserved` after the forwarding callback returns. The marker records a returned response, which can carry a tool error. When the marker is absent, including for historical rows, the downstream outcome is unknown. The gateway refuses replay in either case. An application that retries externally visible work needs downstream idempotency and outcome reconciliation. Keep accepted audit rows according to the operator's retention policy.

## Enroll and rotate through OIDC

Use `kya-evidence/pairing/oidc-enrollment` with an OIDC client for the configured issuer. The client handles discovery, Authorization Code with PKCE, ID-token signature verification and trusted JWKS. Configure step-up or recent login and request `max_age=300` so the token contains `auth_time`.

1. Call `gateway.issueEnrollmentChallenge()`. The ceremony uses an opaque, random, five-minute value.
2. Build an intent with `issuer`, `audience` (the OIDC client ID), `challenge`, the new `publicKey`, and `previousKeyId` (null for initial enrollment). Send `oidcEnrollmentNonce(intent)` as the OIDC authentication request's nonce. The holder of the new key signs `oidcEnrollmentMessage(intent)` with Ed25519.
3. The gateway's `authenticateIdentity` accepts `{idToken, challenge, publicKey, signature}`. The adapter requires the configured issuer and a single audience string, verifies possession of the new key, matches the provider nonce to the intent, checks recent login and consumes the durable challenge. Pass `challenge => gateway.consumeEnrollmentChallenge(challenge)` as `consumeNonce`.
4. Route initial enrollment to `enrollIdentity` and rotation to `rotateIdentity(session, previousKeyId)`. The same registered issuer and subject may move from the current fingerprint to a new key. Existing grants under the former key fail at verification, old pending challenges no longer match, and rotation refuses retired keys.

The OIDC token verifier and principal mapping are host dependencies. The local tests run a cryptographically signed fixture identity ceremony. Deployment with a real provider requires that provider's app registration, approved callbacks and a test identity. [OpenID Connect Core](https://openid.net/specs/openid-connect-core-1_0.html) · [MCP tool calls](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)

Run the [loopback interoperability fixture](../interop/pairing-gateway/README.md) for two signed code flows, real MCP SDK stdio, key rotation and replay refusal.

See [ADR-0054](adr/0054-durable-pairing-mcp-enrollment.md) for the transaction and wire boundaries.

## Require the active Passport

Configure the authoritative registry history reader when opening the gateway. Every route must then include its trusted `passportId`. Pin IDs with the route policy so the request cannot select its own passport.

```js
const gateway = openPairingGateway(databasePath, {
  authenticateIdentity,
  resolveRoute,
  forward,
  passports: {
    registry: registryOrigin,
    readHistory: id => registry.read(id)?.history ?? null,
  },
});
```

Invocation verifies the signed history and matches the active key, agent, principal and exact manifest. A changed key or manifest and a terminal revocation block forwarding even when the pairing proof still verifies. The audit records the Passport head observed at acceptance. The gateway persists the newest authenticated head even on a key or manifest denial and rejects older or conflicting histories after restart. Use the authoritative store for readback. A valid older signed prefix can prove history, while freshness from remote replicas requires independent verification. See the [pilot and readiness plan](PASSPORT-ROADMAP.md).

## Recover delivery outcomes

The gateway stores a delivery record with acceptance and passes its stable `operationId` as a fourth forwarding argument. Translate that ID to an idempotency or receipt mechanism supported by the pinned downstream route. Keep the signed MCP arguments intact.

Use `listUnresolvedDeliveries({ after, limit })` to find accepted, dispatching and unknown rows. `readDelivery(operationId)` returns the request digest and pinned route. A dispatching row can indicate a call currently running or a process that stopped before persisting the result. Call `reconcileDelivery(operationId)` with an `observeDelivery` adapter configured. Have the adapter verify the downstream's receipt and return `{operationId, outcome, receiptDigest}`. The outcomes are `confirmed-applied`, `confirmed-not-applied` and `unknown`. Use a null receipt digest for unknown. An absent receipt or temporary failure does not establish a terminal outcome.

The gateway keeps only the receipt digest, and reconciliation never forwards the operation again. A response-observed state indicates the adapter returned a response. Scope the operator API to authorized hosts. See [ADR-0057](adr/0057-mcp-delivery-recovery.md).

For tenant configuration and public metadata validation, run the [hosted pilot preflight](HOSTED-PILOT.md).

## Close an accepted operation before dispatch

A process can stop after durable acceptance and before claiming dispatch. Inspect `listUnresolvedDeliveries()` and the original audit. A trusted operator may call `cancelDeliveryBeforeDispatch(operationId)` on an accepted operation. The terminal `cancelled-before-dispatch` record retains the consumed challenge and a null receipt digest. Repeating cancellation returns that record. The API refuses all other states, including dispatching and observed responses. Cancellation and dispatch contend atomically on the same SQLite row; cancellation prevents forwarding only when it wins that claim. An uncertain dispatched outcome still requires receipt reconciliation. Authorize a fresh action for any new call. See [ADR-0073](adr/0073-cancel-delivery-before-dispatch.md).
