import type { PassportRecord } from '../passport/index.mjs';
import type { Manifest } from '../index.js';
import type { PairedActionProof, VerifiedPairing } from './index.js';

export interface McpCall {
  server: string;
  tool: string;
  arguments: Record<string, unknown>;
}

export interface McpRoute {
  manifest: Manifest;
  audience: string;
  permission: string;
  revision: string;
  revokedKeyIds: string[];
  revokedGrantDigests: string[];
  passportId?: string;
}

export interface EnrollmentAssertion {
  issuer: string;
  subject: string;
  principalId: string;
  publicKey: string;
}

export interface McpAudit extends VerifiedPairing {
  challenge: string;
  requestDigest: string;
  routeRevision: string;
  server: string;
  tool: string;
  acceptedAt: string;
  operationId?: string;
  downstreamResponseObserved?: true;
  passportId?: string;
  passportHead?: string;
}

export interface McpDelivery {
  operationId: string;
  state: 'accepted' | 'dispatching' | 'unknown' | 'response-observed' | 'confirmed-applied' | 'confirmed-not-applied' | 'cancelled-before-dispatch';
  receiptDigest: string | null;
  challenge: string;
  server: string;
  tool: string;
  routeRevision: string;
  requestDigest: string;
}

export type McpDeliveryObservation =
  | { operationId: string; outcome: 'unknown'; receiptDigest: null }
  | { operationId: string; outcome: 'confirmed-applied' | 'confirmed-not-applied'; receiptDigest: string };

export type McpRefusalCode = 'ENROLLMENT_REFUSED' | 'ROTATION_REFUSED' | 'CHALLENGE_REFUSED'
  | 'INVALID_REQUEST' | 'ROUTE_REFUSED' | 'PAIRING_REFUSED' | 'PASSPORT_REFUSED' | 'ACCEPTANCE_REFUSED';
export interface McpRefusal {
  eventId: number;
  occurredAt: string;
  code: McpRefusalCode;
}
export interface McpRefusalAudit {
  code: McpRefusalCode;
  status: 'recorded' | 'rate-limited' | 'unavailable';
  eventId: number | null;
}
export interface McpRefusalPolicy {
  maxEntries?: number;
  retentionMs?: number;
  maxPerMinute?: number;
}

export interface GatewayDependencies<Session, Result> {
  authenticateIdentity(session: Session, previousKeyId: string | null): EnrollmentAssertion | Promise<EnrollmentAssertion>;
  resolveRoute(server: string, tool: string): McpRoute;
  forward(server: string, revision: string, request: {
    method: 'tools/call';
    params: { name: string; arguments: Record<string, unknown> };
  }, delivery: { operationId: string }): Result | Promise<Result>;
  observeDelivery?(delivery: McpDelivery): McpDeliveryObservation | Promise<McpDeliveryObservation>;
  passports?: {
    registry: string;
    readHistory(passportId: string): PassportRecord[] | null;
  };
  clock?(): string;
  refusalJournal?: McpRefusalPolicy;
}

export interface PairingGateway<Session, Result> {
  issueEnrollmentChallenge(): string;
  consumeEnrollmentChallenge(challenge: string): boolean;
  enrollIdentity(session: Session): Promise<{ principalId: string; keyId: string }>;
  rotateIdentity(session: Session, previousKeyId: string): Promise<{ principalId: string; keyId: string }>;
  issueChallenge(call: McpCall): string;
  invoke(call: McpCall, proof: PairedActionProof): Promise<{ audit: McpAudit; result: Result }>;
  readDelivery(operationId: string): McpDelivery | null;
  listUnresolvedDeliveries(options?: { after?: string; limit?: number }): McpDelivery[];
  cancelDeliveryBeforeDispatch(operationId: string): McpDelivery;
  reconcileDelivery(operationId: string): Promise<McpDelivery>;
  readAudit(challenge: string): McpAudit | null;
  /** Same-error correlation is connection-local; primitive throws return null. */
  refusalAudit(error: unknown): McpRefusalAudit | null;
  listRefusals(options?: { after?: number; limit?: number }): McpRefusal[];
  /** Counters are since open; the append budget is durable and shared. */
  refusalJournalStatus(): {
    recorded: number; rateLimited: number; unavailable: number; retainedEntries: number | null;
    policy: Required<McpRefusalPolicy>;
  };
  close(): void;
}

export function mcpToolCallDigest(call: McpCall): string;
export function openPairingGateway<Session, Result>(
  filename: string, dependencies: GatewayDependencies<Session, Result>,
): PairingGateway<Session, Result>;
