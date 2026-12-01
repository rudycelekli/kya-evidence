import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { test } from 'node:test';
import { digest, keyId } from '../src/index.mjs';
import { passportId, passportPublicKey, signPassportEvent } from '../src/passport/index.mjs';
import { buildPassportRegistryIndex } from '../src/passport/registry-proof.mjs';
import { registryCheckpointBytes, registryWitnessBytes, signRegistryStatement,
  verifyRegistryEndorsements, verifyRegistryCheckpointChain, verifyWitnessedLookup, verifyWitnessedLookupChain,
} from '../src/passport/registry-checkpoint.mjs';

const registry = 'https://registry.example.test';
const now = '2026-11-30T12:06:00.000Z';
const [origin, w1, w2, controller, agent] = Array.from({ length: 5 }, () => generateKeyPairSync('ed25519').privateKey);
const trust = { registry, originPublicKey: passportPublicKey(origin),
  witnessPublicKeys: [passportPublicKey(w1), passportPublicKey(w2)] };
const event = { schema: 'kya.passport-event/v1', operation: 'register', registry, previous: null,
  agentId: 'agent:chain-fixture', principalId: 'principal:chain-fixture', manifestDigest: '12'.repeat(32),
  controllerPublicKey: passportPublicKey(controller), agentPublicKey: passportPublicKey(agent) };
event.passportId = passportId(event);
const record = { event, controllerSignature: signPassportEvent(event, controller), agentSignature: signPassportEvent(event, agent) };
const empty = buildPassportRegistryIndex([], registry);
const populated = buildPassportRegistryIndex([[record]], registry);

function link(epoch, previous, issuedAt, expiresAt, index = populated) {
  const checkpoint = { schema: 'kya.registry-checkpoint/v1', registry, epoch, previous,
    root: index.root, count: index.count, issuedAt, expiresAt };
  const signed = { checkpoint, signature: signRegistryStatement(registryCheckpointBytes(checkpoint), origin) };
  return { signed, endorsements: [w1, w2].map(key => ({ witnessId: keyId(passportPublicKey(key)),
    checkpointDigest: digest(checkpoint), signature: signRegistryStatement(registryWitnessBytes(checkpoint), key) })) };
}
const first = link(1, null, '2026-11-30T12:00:00.000Z', '2026-11-30T12:01:00.000Z', empty);
const second = link(2, digest(first.signed.checkpoint), '2026-11-30T12:02:00.000Z', '2026-11-30T12:03:00.000Z');
const third = link(3, digest(second.signed.checkpoint), '2026-11-30T12:05:00.000Z', '2026-11-30T12:07:00.000Z');
const anchored = { ...trust, checkpointPin: { epoch: 1, checkpointDigest: digest(first.signed.checkpoint) } };
const chain = [first, second, third];

test('legacy endorsements capture approved witnesses before visiting the signed packet', () => {
  const attackers = [controller, agent];
  const approved = structuredClone(trust);
  const malicious = new Proxy(third.signed, { ownKeys(target) {
    approved.witnessPublicKeys = attackers.map(passportPublicKey);
    return Reflect.ownKeys(target);
  } });
  const endorsements = attackers.map(key => ({ witnessId: keyId(passportPublicKey(key)),
    checkpointDigest: digest(third.signed.checkpoint),
    signature: signRegistryStatement(registryWitnessBytes(third.signed.checkpoint), key) }));
  assert.throws(() => verifyRegistryEndorsements(malicious, endorsements, approved, now), /mismatch/);
  assert.deepEqual(approved.witnessPublicKeys, attackers.map(passportPublicKey));
});

test('legacy lookup captures approved query before visiting the signed packet', () => {
  const query = { kind: 'passport', digest: event.passportId };
  const substituted = { kind: 'fingerprint', digest: event.manifestDigest };
  const malicious = new Proxy(third.signed, { ownKeys(target) {
    Object.assign(query, substituted);
    return Reflect.ownKeys(target);
  } });
  assert.throws(() => verifyWitnessedLookup(query, populated.prove(substituted), malicious,
    third.endorsements, trust, now), /key mismatch/i);
  assert.deepEqual(query, substituted);
});

test('bridges expired historical checkpoints to a fresh final checkpoint and exact lookup root', () => {
  const before = structuredClone(chain);
  assert.deepEqual(verifyRegistryCheckpointChain(chain, anchored, now), {
    checkpoint: third.signed.checkpoint, checkpointDigest: digest(third.signed.checkpoint),
  });
  const query = { kind: 'passport', digest: event.passportId };
  assert.deepEqual(verifyWitnessedLookupChain(query, populated.prove(query), chain, anchored, now), {
    checkpointDigest: digest(third.signed.checkpoint), epoch: 3, value: { head: digest(record), sequence: 1 },
  });
  assert.throws(() => verifyWitnessedLookupChain(query, empty.prove(query), chain, anchored, now), /proof|absence/i);
  assert.deepEqual(chain, before);
});

test('refuses signed higher epochs that pass the legacy pin policy but disconnect from the anchor', () => {
  const disconnected = link(4, 'ff'.repeat(32), '2026-11-30T12:05:00.000Z', '2026-11-30T12:07:00.000Z');
  assert.equal(verifyRegistryEndorsements(disconnected.signed, disconnected.endorsements, anchored, now).checkpoint.epoch, 4);
  assert.throws(() => verifyRegistryCheckpointChain([first, disconnected], anchored, now), /does not extend/);
  assert.throws(() => verifyRegistryCheckpointChain([first, third], anchored, now), /does not extend/);
  assert.throws(() => verifyRegistryCheckpointChain([third], anchored, now), /does not extend/);
  const wrongPredecessor = link(2, 'ff'.repeat(32), '2026-11-30T12:05:00.000Z', '2026-11-30T12:07:00.000Z');
  assert.throws(() => verifyRegistryCheckpointChain([first, wrongPredecessor], anchored, now), /does not extend/);
});

test('requires the exact signed anchor statement and retains fresh-anchor idempotence', () => {
  assert.throws(() => verifyRegistryCheckpointChain(chain, trust, now), /fields/);
  assert.throws(() => verifyRegistryCheckpointChain(chain, { ...anchored,
    checkpointPin: { epoch: 1, checkpointDigest: 'ff'.repeat(32) } }, now), /forked/);
  const pinnedThird = { ...trust, checkpointPin: { epoch: 3, checkpointDigest: digest(third.signed.checkpoint) } };
  assert.equal(verifyRegistryCheckpointChain([third], pinnedThird, now).checkpoint.epoch, 3);
  assert.throws(() => verifyRegistryCheckpointChain([first], anchored, now), /freshness/);
});

test('refuses a successor issued before the authenticated anchor and future historical links', () => {
  const backwards = link(2, digest(first.signed.checkpoint), '2026-11-30T11:59:00.000Z', '2026-11-30T12:00:00.000Z');
  assert.throws(() => verifyRegistryCheckpointChain([first, backwards, third], anchored, now), /issuance/);
  const future = link(2, digest(first.signed.checkpoint), '2026-11-30T12:07:00.000Z', '2026-11-30T12:08:00.000Z');
  assert.throws(() => verifyRegistryCheckpointChain([first, future, third], anchored, now), /issuance/);
});

test('verifies every intermediate endorsement and origin signature under the fixed roster', () => {
  for (const mutate of [
    middle => { middle.endorsements.pop(); },
    middle => { middle.endorsements[1] = middle.endorsements[0]; },
    middle => { middle.signed.signature = 'A'.repeat(86); },
    middle => { middle.endorsements[0].signature = 'A'.repeat(86); },
  ]) {
    const broken = structuredClone(chain); mutate(broken[1]);
    assert.throws(() => verifyRegistryCheckpointChain(broken, anchored, now), /incomplete|mismatch|signature/);
  }
});

test('enforces final expiry and roster minimum epoch without changing historical freshness rules', () => {
  assert.throws(() => verifyRegistryCheckpointChain(chain, anchored, '2026-11-30T12:07:00.000Z'), /freshness/);
  assert.throws(() => verifyRegistryCheckpointChain(chain, { ...anchored, minimumEpoch: 2 }, now), /predates/);
});

test('bounds chain length and refuses executable or extra link fields', () => {
  assert.throws(() => verifyRegistryCheckpointChain([], anchored, now), /length/);
  assert.throws(() => verifyRegistryCheckpointChain(Array(65).fill(first), anchored, now), /length/);
  assert.throws(() => verifyRegistryCheckpointChain([{ ...first, ignored: true }], anchored, now), /fields/);
  assert.throws(() => verifyRegistryCheckpointChain(chain, { ...anchored, allowStale: true }, now), /fields/);
  let read = false;
  const executable = { get signed() { read = true; return first.signed; }, endorsements: first.endorsements };
  assert.throws(() => verifyRegistryCheckpointChain([executable], anchored, now), /accessor/);
  assert.equal(read, false);
});

test('untrusted chain traps cannot replace approved origin, witnesses or bootstrap anchor', () => {
  const keys = Array.from({ length: 3 }, () => generateKeyPairSync('ed25519').privateKey);
  const checkpoint = { ...third.signed.checkpoint, root: 'fe'.repeat(32) };
  const forged = { signed: { checkpoint, signature: signRegistryStatement(registryCheckpointBytes(checkpoint), keys[0]) },
    endorsements: keys.slice(1).map(key => ({ witnessId: keyId(passportPublicKey(key)),
      checkpointDigest: digest(checkpoint), signature: signRegistryStatement(registryWitnessBytes(checkpoint), key) })) };
  const approvedTrust = structuredClone(anchored);
  const malicious = new Proxy([forged], { ownKeys(target) {
    Object.assign(approvedTrust, { originPublicKey: passportPublicKey(keys[0]),
      witnessPublicKeys: keys.slice(1).map(passportPublicKey),
      checkpointPin: { epoch: checkpoint.epoch, checkpointDigest: digest(checkpoint) } });
    return Reflect.ownKeys(target);
  } });
  assert.throws(() => verifyRegistryCheckpointChain(malicious, approvedTrust, now), /signature/);
  assert.equal(approvedTrust.originPublicKey, passportPublicKey(keys[0]));
});

test('combined lookup captures the approved query before an untrusted chain can change it', () => {
  const approvedQuery = { kind: 'passport', digest: event.passportId };
  const substituted = { kind: 'fingerprint', digest: event.manifestDigest };
  const wrongProof = populated.prove(substituted);
  const malicious = new Proxy(chain, { ownKeys(target) {
    Object.assign(approvedQuery, substituted);
    return Reflect.ownKeys(target);
  } });
  assert.throws(() => verifyWitnessedLookupChain(approvedQuery, wrongProof, malicious, anchored, now), /key mismatch/i);
  assert.deepEqual(approvedQuery, substituted);
  let read = false;
  const accessor = { kind: 'passport', get digest() { read = true; return event.passportId; } };
  assert.throws(() => verifyWitnessedLookupChain(accessor, populated.prove(substituted), chain, anchored, now), /accessor/);
  assert.equal(read, false);
});

test('accepts all 64 authenticated links and refuses repeated or reordered links', () => {
  const links = [first];
  const start = Date.parse(first.signed.checkpoint.issuedAt);
  for (let epoch = 2; epoch <= 64; epoch++) {
    const issued = start + (epoch - 1) * 1000;
    links.push(link(epoch, digest(links.at(-1).signed.checkpoint),
      new Date(issued).toISOString(), new Date(issued + 300_000).toISOString()));
  }
  assert.equal(verifyRegistryCheckpointChain(links, anchored, new Date(start + 64_000).toISOString()).checkpoint.epoch, 64);
  assert.throws(() => verifyRegistryCheckpointChain([first, second, second, third], anchored, now), /issuance/);
  assert.throws(() => verifyRegistryCheckpointChain([first, third, second], anchored, now), /extend/);
});
