import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { digest, keyId } from '../src/index.mjs';
import { signPairingGrant, signPairedAction, verifyPairedAction } from '../src/pairing/index.mjs';
import { mcpToolCallDigest, openPairingGateway } from 'kya-evidence/pairing/mcp-gateway';

const keys = Array.from({ length: 3 }, () => generateKeyPairSync('ed25519'));
const [principal, next, agent] = keys;
const manifest = JSON.parse(readFileSync(new URL('../examples/manifest.json', import.meta.url)));
manifest.issuedAt = '2026-11-14T13:00:00.000Z';
manifest.expiresAt = '2026-11-14T15:00:00.000Z';
manifest.scope.permissions.push('read:tool');
manifest.system.tools.push(...['read_file', 'write_file'].map(id => ({ id, version: '1', permissions: ['read:tool'] })));
const principalId = manifest.principal.id;
const call = { server: 'local:files', tool: 'read_file', arguments: { path: 'example.txt' } };
const initialTime = '2026-11-14T14:00:00.000Z';
const pem = key => key.publicKey.export({ format: 'pem', type: 'spki' });

test('refusal policies reject invalid values and executable fields before creating storage', t => {
  const f = fixture(t);
  for (const policy of [null, [], '', { maxEntries: 0 }, { maxEntries: 10_001 },
    { maxPerMinute: 0 }, { retentionMs: 2_592_000_001 }, { extra: true }]) {
    assert.throws(() => openPairingGateway(f.filename, { ...f.dependencies, refusalJournal: policy }));
    assert.equal(existsSync(f.filename), false);
  }
  let invoked = false;
  const policy = {};
  Object.defineProperty(policy, 'maxEntries', { enumerable: true, get() { invoked = true; return 1; } });
  assert.throws(() => openPairingGateway(f.filename, { ...f.dependencies, refusalJournal: policy }), /accessor/i);
  assert.equal(invoked, false);
  assert.equal(existsSync(f.filename), false);
});

test('durable refusal metadata excludes caller data and does not authorize replay', async t => {
  const f = fixture(t), gateway = f.open();
  t.after(() => gateway.close());
  await gateway.enrollIdentity('fixture-login');
  const challenge = gateway.issueChallenge(call);
  const bad = f.makeProof(challenge);
  bad.grant.signature = 'private-token-marker';
  let error;
  try { await gateway.invoke(call, bad); } catch (caught) { error = caught; }
  assert.ok(error);
  assert.deepEqual(gateway.refusalAudit(error), { code: 'PAIRING_REFUSED', status: 'recorded', eventId: 1 });
  assert.deepEqual(gateway.listRefusals(), [{ eventId: 1, occurredAt: initialTime, code: 'PAIRING_REFUSED' }]);
  assert.equal(JSON.stringify(gateway.listRefusals()).includes('private-token-marker'), false);
  assert.equal(f.forwarded.length, 0);
  assert.equal(gateway.readAudit(challenge), null);
  await gateway.invoke(call, f.makeProof(challenge));
  assert.equal(f.forwarded.length, 1);
  await assert.rejects(gateway.invoke(call, f.makeProof(challenge)), /challenge/i);
  assert.equal(gateway.listRefusals().at(-1).code, 'CHALLENGE_REFUSED');
  const reopened = f.open();
  try { assert.deepEqual(reopened.listRefusals(), gateway.listRefusals()); }
  finally { reopened.close(); }
});

test('refusal row and append budgets persist with monotonic retention IDs', t => {
  const f = fixture(t);
  f.dependencies.refusalJournal = { maxEntries: 2, maxPerMinute: 3, retentionMs: 1000 };
  const gateway = f.open(); t.after(() => gateway.close());
  const deny = g => { try { g.issueChallenge(null); } catch (error) { return error; } };
  for (let i = 0; i < 3; i++) deny(gateway);
  assert.deepEqual(gateway.listRefusals().map(x => x.eventId), [2, 3]);
  assert.equal(gateway.refusalAudit(deny(gateway)).status, 'rate-limited');
  assert.equal(gateway.refusalJournalStatus().rateLimited, 1);
  const second = f.open();
  try { assert.equal(second.refusalAudit(deny(second)).status, 'rate-limited'); }
  finally { second.close(); }
  f.setTime('2026-11-14T14:01:00.000Z');
  deny(gateway);
  assert.deepEqual(gateway.listRefusals(), [{ eventId: 4, occurredAt: '2026-11-14T14:01:00.000Z', code: 'CHALLENGE_REFUSED' }]);
  assert.deepEqual(gateway.listRefusals({ after: 4 }), []);
  f.setTime(initialTime);
  assert.equal(gateway.refusalAudit(deny(gateway)).status, 'unavailable');
  assert.equal(gateway.refusalJournalStatus().unavailable, 1);
  assert.throws(() => gateway.listRefusals(), /clock rolled back/);
  assert.throws(() => gateway.listRefusals({ after: -1 }), /pagination/);
  assert.equal(f.forwarded.length, 0);
});

test('refusal storage faults and immutable exceptions preserve the exact original refusal', async t => {
  const { DatabaseSync } = await import('node:sqlite');
  const f = fixture(t);
  const original = Object.freeze(new Error('sensitive-identity-marker'));
  const g = openPairingGateway(f.filename, { ...f.dependencies, resolveRoute: () => { throw original; } });
  t.after(() => g.close());
  const db = new DatabaseSync(f.filename);
  db.exec("CREATE TRIGGER refusal_full BEFORE INSERT ON gateway_refusal BEGIN SELECT RAISE(ABORT, 'fixture full'); END;");
  assert.throws(() => g.issueChallenge(call), error => error === original);
  assert.deepEqual(g.refusalAudit(original), { code: 'CHALLENGE_REFUSED', status: 'unavailable', eventId: null });
  assert.equal(g.refusalJournalStatus().unavailable, 1);
  assert.deepEqual(g.listRefusals(), []);
  db.close();
  const primitive = openPairingGateway(f.filename + '.primitive', { ...f.dependencies, resolveRoute: () => { throw 'primitive-fixture'; } });
  t.after(() => primitive.close());
  assert.throws(() => primitive.issueChallenge(call), error => error === 'primitive-fixture');
  assert.equal(primitive.refusalAudit('primitive-fixture'), null);
  assert.equal(primitive.listRefusals().length, 1);
});

test('downstream delivery failures do not enter the authorization refusal journal', async t => {
  const f = fixture(t);
  const failure = new Error('downstream-private-marker');
  f.dependencies.forward = () => { throw failure; };
  const gateway = f.open(); t.after(() => gateway.close());
  await gateway.enrollIdentity('fixture-login');
  const challenge = gateway.issueChallenge(call);
  await assert.rejects(gateway.invoke(call, f.makeProof(challenge)), error => error === failure);
  assert.deepEqual(gateway.listRefusals(), []);
  assert.equal(gateway.refusalAudit(failure), null);
  assert.equal(gateway.listUnresolvedDeliveries()[0].state, 'unknown');
});

test('concurrent refusal writers share one durable append budget', async t => {
  const { execFile } = await import('node:child_process');
  const { promisify } = await import('node:util');
  const f = fixture(t);
  f.dependencies.refusalJournal = { maxEntries: 3, maxPerMinute: 3, retentionMs: 1000 };
  const gateway = f.open(); t.after(() => gateway.close());
  const script = `
    import { openPairingGateway } from './src/pairing/mcp-gateway.mjs';
    const [filename, policy, now] = JSON.parse(process.argv[1]);
    const g = openPairingGateway(filename, { refusalJournal: policy, clock: () => now });
    for(let i=0;i<3;i++){try{g.issueChallenge(null);}catch{}}
    g.close();
  `;
  await Promise.all([1, 2].map(() => promisify(execFile)(process.execPath, ['--input-type=module', '-e', script,
    JSON.stringify([f.filename, f.dependencies.refusalJournal, initialTime])], { cwd: new URL('..', import.meta.url) })));
  assert.equal(gateway.listRefusals().length, 3);
  let error;
  try { gateway.issueChallenge(null); } catch (caught) { error = caught; }
  assert.equal(gateway.refusalAudit(error).status, 'rate-limited');
});

function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'kya-gateway-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const route = {
    manifest, audience: 'local:gateway', permission: 'read:tool', revision: 'ab'.repeat(32),
    revokedKeyIds: [], revokedGrantDigests: [],
  };
  let time = initialTime;
  const forwarded = [];
  const dependencies = {
    async authenticateIdentity(session) {
      const key = session === 'fixture-login' ? principal : session === 'fixture-rotation' ? next : null;
      if (!key) throw new Error('Login refused');
      return { issuer: 'https://issuer.example', subject: 'synthetic', principalId, publicKey: pem(key) };
    },
    resolveRoute() { return route; },
    async forward(server, revision, request) {
      forwarded.push({ server, revision, request });
      return 'fixture-result';
    },
    clock: () => time,
  };
  const filename = join(dir, 'gateway.sqlite');
  const open = () => openPairingGateway(filename, dependencies);
  const makeProof = (challenge, key = principal, requested = call, agentKeys = agent) => {
    const grant = signPairingGrant({
      schema: 'kya.pairing-grant/v1', principalId, agentKeyId: keyId(agentKeys.publicKey),
      manifestDigest: digest(manifest), audience: route.audience, permission: route.permission,
      issuedAt: '2026-11-14T13:55:00.000Z', expiresAt: '2026-11-14T14:10:00.000Z',
    }, key.privateKey);
    const action = signPairedAction({
      schema: 'kya.paired-action/v1', grantDigest: digest(grant),
      challenge, requestDigest: mcpToolCallDigest(requested),
    }, agentKeys.privateKey);
    return { grant, action };
  };
  return { route, forwarded, dependencies, open, makeProof, setTime: value => { time = value; }, filename };
}

test('blocks unauthenticated enrollment and keeps identity and replay state across connections and restart', async t => {
  const f = fixture(t);
  const gateway = f.open();
  await assert.rejects(gateway.enrollIdentity('forged-login'), /login/i);
  assert.throws(() => gateway.issueChallenge(call), /enrollment/i);
  await gateway.enrollIdentity('fixture-login');
  const challenge = gateway.issueChallenge(call);
  const proof = f.makeProof(challenge);
  const second = f.open();
  const runs = await Promise.allSettled([gateway.invoke(call, proof), second.invoke(call, proof)]);
  assert.deepEqual(runs.map(run => run.status).sort(), ['fulfilled', 'rejected']);
  assert.deepEqual(f.forwarded, [{
    server: call.server, revision: f.route.revision,
    request: { method: 'tools/call', params: { name: call.tool, arguments: call.arguments } },
  }]);
  const audit = gateway.readAudit(challenge);
  assert.equal(audit.downstreamResponseObserved, true);
  assert.equal(audit.actionDigest, digest(proof.action));
  gateway.close();
  second.close();
  const restarted = f.open();
  try {
    assert.deepEqual(restarted.readAudit(challenge), audit);
    assert.equal(restarted.readDelivery(audit.operationId).state, 'response-observed');
    await assert.rejects(restarted.invoke(call, proof), /challenge/i);
  } finally {
    restarted.close();
  }
});

test('binds exact server, tool, arguments and route revision and checks expiry', async t => {
  const f = fixture(t);
  const gateway = f.open();
  t.after(() => gateway.close());
  await gateway.enrollIdentity('fixture-login');
  const challenge = gateway.issueChallenge(call);
  const proof = f.makeProof(challenge);
  for (const changed of [
    { ...call, server: 'local:other' },
    { ...call, tool: 'write_file' },
    { ...call, arguments: { path: 'changed.txt' } },
  ]) {
    assert.notEqual(mcpToolCallDigest(changed), mcpToolCallDigest(call));
    await assert.rejects(gateway.invoke(changed, proof), /challenge/i);
  }
  f.route.revision = 'cd'.repeat(32);
  await assert.rejects(gateway.invoke(call, proof), /challenge/i);
  f.route.revision = 'ab'.repeat(32);
  f.setTime('2026-11-14T14:01:00.000Z');
  await assert.rejects(gateway.invoke(call, proof), /challenge/i);
  assert.deepEqual(f.forwarded, []);
});

test('rotates an authenticated identity and rejects stale sessions, grants and challenges', async t => {
  const f = fixture(t);
  const gateway = f.open();
  t.after(() => gateway.close());
  const enrolled = await gateway.enrollIdentity('fixture-login');
  const stale = gateway.issueChallenge(call);
  await assert.rejects(gateway.rotateIdentity('forged-login', enrolled.keyId), /login/i);
  const rotated = await gateway.rotateIdentity('fixture-rotation', enrolled.keyId);
  assert.equal(rotated.keyId, keyId(next.publicKey));
  await assert.rejects(gateway.rotateIdentity('fixture-login', rotated.keyId), /rotation/i);
  await assert.rejects(gateway.rotateIdentity('fixture-rotation', enrolled.keyId), /rotation/i);
  await assert.rejects(gateway.invoke(call, f.makeProof(stale)), /challenge/i);
  const fresh = gateway.issueChallenge(call);
  await assert.rejects(gateway.invoke(call, f.makeProof(fresh)), /principal/i);
  assert.equal((await gateway.invoke(call, f.makeProof(fresh, next))).audit.principalKeyId, rotated.keyId);
});

test('commits acceptance before forwarding and refuses automatic retries after a downstream error', async t => {
  const f = fixture(t);
  let attempts = 0;
  f.dependencies.forward = async () => {
    attempts++;
    throw new Error('Downstream outcome unknown');
  };
  const gateway = f.open();
  t.after(() => gateway.close());
  await gateway.enrollIdentity('fixture-login');
  const challenge = gateway.issueChallenge(call);
  const proof = f.makeProof(challenge);
  await assert.rejects(gateway.invoke(call, proof), /downstream/i);
  assert.equal(gateway.readAudit(challenge).downstreamResponseObserved, undefined);
  assert.equal(gateway.readDelivery(gateway.readAudit(challenge).operationId).state, 'unknown');
  await assert.rejects(gateway.invoke(call, proof), /challenge/i);
  assert.equal(attempts, 1);
});

test('signed OIDC login binds a one-time nonce to possession of the new key and rotation intent', async t => {
  const { sign, verify } = await import('node:crypto');
  const { createOidcEnrollmentAuthenticator, oidcEnrollmentMessage, oidcEnrollmentNonce } =
    await import('kya-evidence/pairing/oidc-enrollment');
  const f = fixture(t);
  const issuer = 'https://issuer.example';
  const audience = 'fixture-client';
  const provider = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const now = Date.parse(initialTime) / 1000;
  const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');
  const header = encode({ alg: 'RS256', typ: 'JWT' });
  function token(claims) {
    const content = header + '.' + encode(claims);
    return content + '.' + sign('sha256', Buffer.from(content), provider.privateKey).toString('base64url');
  }
  f.dependencies.authenticateIdentity = createOidcEnrollmentAuthenticator({
    issuer, audience, clock: f.dependencies.clock,
    async verifyIdToken(idToken) {
      const [head, data, signature, extra] = idToken.split('.');
      assert.equal(head, header);
      assert.equal(extra, undefined);
      assert.ok(verify('sha256', Buffer.from(head + '.' + data), provider.publicKey, Buffer.from(signature, 'base64url')));
      return JSON.parse(Buffer.from(data, 'base64url').toString());
    },
    resolvePrincipal(expectedIssuer, subject) {
      assert.equal(expectedIssuer, issuer);
      assert.equal(subject, 'synthetic');
      return principalId;
    },
    consumeNonce(challenge) { return gateway.consumeEnrollmentChallenge(challenge); },
  });
  const gateway = f.open();
  t.after(() => gateway.close());
  function session(key, previousKeyId, overrides = {}) {
    const intent = { issuer, audience, challenge: gateway.issueEnrollmentChallenge(), publicKey: pem(key), previousKeyId };
    return {
      idToken: token({ iss: issuer, aud: audience, sub: 'synthetic', nonce: oidcEnrollmentNonce(intent),
        iat: now, exp: now + 300, auth_time: now, ...overrides }),
      challenge: intent.challenge, publicKey: intent.publicKey,
      signature: sign(null, oidcEnrollmentMessage(intent), key.privateKey).toString('base64url'),
    };
  }
  const enrollment = session(principal, null);
  await assert.rejects(gateway.enrollIdentity({ ...enrollment, publicKey: pem(next) }), /signature/i);
  await assert.rejects(gateway.enrollIdentity(session(principal, null, { auth_time: now - 301 })), /fresh/i);
  await assert.rejects(gateway.enrollIdentity(session(principal, null, { aud: 'another-client' })), /claims/i);
  await assert.rejects(gateway.enrollIdentity(session(principal, null, { nonce: '00'.repeat(32) })), /claims/i);
  const original = await gateway.enrollIdentity(enrollment);
  await assert.rejects(gateway.enrollIdentity(enrollment), /challenge/i);
  const renewal = session(next, original.keyId);
  await assert.rejects(gateway.enrollIdentity(renewal), /signature/i);
  const rotated = await gateway.rotateIdentity(renewal, original.keyId);
  assert.equal(rotated.keyId, keyId(next.publicKey));
  await assert.rejects(gateway.rotateIdentity(renewal, original.keyId), /challenge/i);
});

test('separate processes contend on the same durable challenge and only one forwards', async t => {
  const { execFile } = await import('node:child_process');
  const { promisify } = await import('node:util');
  const f = fixture(t);
  const gateway = f.open();
  try {
    await gateway.enrollIdentity('fixture-login');
    const challenge = gateway.issueChallenge(call);
    const input = JSON.stringify({
      filename: f.filename, call, proof: f.makeProof(challenge), route: f.route, now: initialTime,
    });
    const childCode = `
      import { openPairingGateway } from 'kya-evidence/pairing/mcp-gateway';
      const { filename, call, proof, route, now } = JSON.parse(process.argv[1]);
      const gateway = openPairingGateway(filename, {
        authenticateIdentity() { throw Error('Unexpected enrollment'); },
        resolveRoute: () => route,
        clock: () => now,
        forward: () => process.stdout.write('forwarded'),
      });
      try {
        await gateway.invoke(call, proof);
      } catch (error) {
        if (error.message !== 'Challenge unavailable') throw error;
        process.stdout.write('replayed');
      } finally {
        gateway.close();
      }
    `;
    const run = () => promisify(execFile)(process.execPath, ['--input-type=module', '-e', childCode, input], {
      cwd: new URL('..', import.meta.url), timeout: 15_000,
    });
    const results = await Promise.all([run(), run()]);
    assert.deepEqual(results.map(result => result.stdout).sort(), ['forwarded', 'replayed']);
    assert.equal(gateway.readAudit(challenge).requestDigest, mcpToolCallDigest(call));
  } finally {
    gateway.close();
  }
});

test('requires the currently registered passport key and manifest before consuming or forwarding', async t => {
  const { passportId, signPassportEvent } = await import('kya-evidence/passport');
  const { openPassportRegistry } = await import('kya-evidence/passport/registry');
  const f = fixture(t);
  const registry = 'https://registry.example';
  const store = openPassportRegistry(f.filename + '.passports', registry);
  t.after(() => store.close());
  const event = {
    schema: 'kya.passport-event/v1', registry, operation: 'register', previous: null,
    principalId, agentId: manifest.agent.id, manifestDigest: digest(manifest),
    controllerPublicKey: pem(principal), agentPublicKey: pem(agent),
  };
  event.passportId = passportId(event);
  f.route.passportId = event.passportId;
  const seal = (payload, keys = agent) => ({
    event: payload, controllerSignature: signPassportEvent(payload, principal.privateKey),
    agentSignature: keys === null ? null : signPassportEvent(payload, keys.privateKey),
  });
  let state = store.append(seal(event));
  f.dependencies.passports = { registry, readHistory: id => store.read(id)?.history ?? null };
  const gateway = f.open();
  t.after(() => gateway.close());
  await gateway.enrollIdentity('fixture-login');

  const first = gateway.issueChallenge(call);
  const admitted = await gateway.invoke(call, f.makeProof(first));
  assert.equal(admitted.audit.passportHead, state.head);
  assert.equal(gateway.readAudit(first).passportId, state.passportId);

  const assertRefused = async (challenge, proof) => {
    verifyPairedAction(proof, {
      manifest, principalId, principalKeyId: keyId(principal.publicKey),
      audience: f.route.audience, permission: f.route.permission,
      challenge, now: initialTime, requestDigest: mcpToolCallDigest(call),
      revokedKeyIds: [], revokedGrantDigests: [],
    });
    const before = f.forwarded.length;
    await assert.rejects(gateway.invoke(call, proof), /passport authorization refused/i);
    assert.equal(f.forwarded.length, before);
    assert.equal(gateway.readAudit(challenge), null);
  };
  const challenge = gateway.issueChallenge(call);
  const originalProof = f.makeProof(challenge);
  state = store.append(seal({ ...event, operation: 'rotate', previous: state.head, agentPublicKey: pem(next) }, next));
  await assertRefused(challenge, originalProof);
  const replacementProof = f.makeProof(challenge, principal, call, next);
  assert.equal((await gateway.invoke(call, replacementProof)).audit.passportHead, state.head);

  const forOldManifest = gateway.issueChallenge(call);
  state = store.append(seal({
    ...event, operation: 'revise', previous: state.head, agentPublicKey: pem(next),
    manifestDigest: digest({ revision: 'different manifest' }),
  }, next));
  await assertRefused(forOldManifest, f.makeProof(forOldManifest, principal, call, next));

  const afterRevocation = gateway.issueChallenge(call);
  store.append(seal({
    ...event, operation: 'revoke', previous: state.head, manifestDigest: state.current.manifestDigest,
    agentPublicKey: null,
  }, null));
  await assertRefused(afterRevocation, f.makeProof(afterRevocation, principal, call, next));

  // This prefix was the active history before the manifest revision and revocation.
  const staleHistory = state.history.slice(0, 2);
  f.dependencies.passports.readHistory = () => staleHistory;
  const reopened = f.open();
  t.after(() => reopened.close());
  await assert.rejects(reopened.invoke(call, f.makeProof(afterRevocation, principal, call, next)), /rolled back/i);
  assert.equal(reopened.readAudit(afterRevocation), null);
  assert.equal(f.forwarded.length, 2);
});

test('passport enforcement refuses omitted policy, missing history, and a substituted passport ID', async t => {
  const { passportId, signPassportEvent } = await import('kya-evidence/passport');
  const f = fixture(t);
  const registry = 'https://registry.example';
  let history = null;
  f.dependencies.passports = { registry, readHistory: () => history };
  const gateway = f.open();
  t.after(() => gateway.close());
  await gateway.enrollIdentity('fixture-login');
  assert.throws(() => gateway.issueChallenge(call), /fields/i);
  f.route.passportId = digest('different passport');
  const challenge = gateway.issueChallenge(call);
  const proof = f.makeProof(challenge);
  await assert.rejects(gateway.invoke(call, proof), /history/i);
  const event = {
    schema: 'kya.passport-event/v1', registry, operation: 'register', previous: null,
    principalId, agentId: manifest.agent.id, manifestDigest: digest(manifest),
    controllerPublicKey: pem(principal), agentPublicKey: pem(agent),
  };
  event.passportId = passportId(event);
  history = [{
    event, controllerSignature: signPassportEvent(event, principal.privateKey),
    agentSignature: signPassportEvent(event, agent.privateKey),
  }];
  await assert.rejects(gateway.invoke(call, proof), /passport identity mismatch/i);
  assert.equal(gateway.readAudit(challenge), null);
  assert.equal(f.forwarded.length, 0);
});

test('recovers an unknown delivery after a process dies during forwarding', async t => {
  const { execFile } = await import('node:child_process');
  const { promisify } = await import('node:util');
  const f = fixture(t);
  const gateway = f.open();
  t.after(() => gateway.close());
  await gateway.enrollIdentity('fixture-login');
  const challenge = gateway.issueChallenge(call);
  const proof = f.makeProof(challenge);
  const input = JSON.stringify({ filename: f.filename, call, proof, route: f.route, now: initialTime });
  const child = `
    import { writeFileSync } from 'node:fs';
    import { openPairingGateway } from 'kya-evidence/pairing/mcp-gateway';
    const { filename, call, proof, route, now } = JSON.parse(process.argv[1]);
    const gateway = openPairingGateway(filename, {
      resolveRoute: () => route,
      clock: () => now,
      forward(_server, _revision, _request, { operationId }) {
        writeFileSync(filename + '.downstream', operationId, { flag: 'wx' });
        process.exit(74);
      },
    });
    await gateway.invoke(call, proof);
  `;
  await assert.rejects(promisify(execFile)(process.execPath, ['--input-type=module', '-e', child, input], {
    cwd: new URL('..', import.meta.url), timeout: 15_000,
  }), { code: 74 });
  const operationId = readFileSync(f.filename + '.downstream', 'utf8');
  assert.equal(gateway.readAudit(challenge).operationId, operationId);
  assert.equal(gateway.readAudit(challenge).downstreamResponseObserved, undefined);

  let observation = { operationId: digest('another operation'), outcome: 'unknown', receiptDigest: null };
  f.dependencies.observeDelivery = delivery => {
    assert.equal(delivery.routeRevision, f.route.revision);
    assert.equal(delivery.requestDigest, mcpToolCallDigest(call));
    return observation;
  };
  const reopened = f.open();
  t.after(() => reopened.close());
  assert.equal(reopened.readDelivery(operationId).state, 'dispatching');
  assert.deepEqual(reopened.listUnresolvedDeliveries({ limit: 1 }).map(d => d.operationId), [operationId]);
  await assert.rejects(reopened.reconcileDelivery(operationId), /observation mismatch/i);
  observation = { operationId, outcome: 'unknown', receiptDigest: null };
  assert.equal((await reopened.reconcileDelivery(operationId)).state, 'dispatching');
  observation = { operationId, outcome: 'confirmed-applied', receiptDigest: digest({ operationId }) };
  assert.equal((await reopened.reconcileDelivery(operationId)).receiptDigest, observation.receiptDigest);
  assert.equal(reopened.readDelivery(operationId).state, 'confirmed-applied');
  assert.deepEqual(reopened.listUnresolvedDeliveries(), []);
  await assert.rejects(reopened.invoke(call, proof), /challenge/i);
  assert.equal(f.forwarded.length, 0);
});

// Stop immediately before the real accepted -> dispatching SQL statement. This
// fault injector leaves the production acceptance and forwarding code unchanged.
async function dispatchBoundary(f, proof) {
  const { spawn } = await import('node:child_process');
  const child = spawn(process.execPath, ['--input-type=module', '-e', `
    import { DatabaseSync } from 'node:sqlite';
    import { readSync, writeSync, writeFileSync } from 'node:fs';
    import { openPairingGateway } from 'kya-evidence/pairing/mcp-gateway';
    const input = JSON.parse(process.argv[1]);
    const prepare = DatabaseSync.prototype.prepare;
    DatabaseSync.prototype.prepare = function(sql) {
      const statement = prepare.call(this, sql);
      if (sql.startsWith('UPDATE mcp_delivery SET state =')) {
        const run = statement.run.bind(statement);
        statement.run = (...args) => {
          if (args[0] === 'dispatching') {
            writeSync(1, 'ready\\n');
            readSync(0, Buffer.alloc(1), 0, 1, null);
          }
          return run(...args);
        };
      }
      return statement;
    };
    const gateway = openPairingGateway(input.filename, {
      resolveRoute: () => input.route, clock: () => input.now,
      forward() { writeFileSync(input.filename + '.forwarded', 'once', { flag: 'wx' }); return 'fixture'; },
    });
    try { await gateway.invoke(input.call, input.proof); writeSync(1, 'forwarded\\n'); }
    catch (error) { writeSync(1, 'refused:' + error.message + '\\n'); }
    finally { gateway.close(); }
  `, JSON.stringify({ filename: f.filename, route: f.route, now: initialTime, call, proof })], {
    cwd: new URL('..', import.meta.url), stdio: ['pipe', 'pipe', 'pipe'],
  });
  let output = '';
  let stderr = '';
  let readyResolve;
  let readyReject;
  const ready = new Promise((resolve, reject) => { readyResolve = resolve; readyReject = reject; });
  child.stdout.on('data', data => {
    output += data;
    if (output.includes('ready\n')) readyResolve();
  });
  child.stderr.on('data', data => { stderr += data; });
  const exited = new Promise((resolve, reject) => {
    child.on('error', reject);
    child.on('exit', (code, signal) => {
      if (!output.includes('ready\n')) readyReject(new Error('Dispatch child stopped before boundary: ' + stderr));
      resolve({ code, signal, output, stderr });
    });
  });
  await ready;
  return { child, exited };
}

test('cancels a reopened accepted delivery without a receipt or another invocation', { timeout: 15_000 }, async t => {
  const f = fixture(t);
  const gateway = f.open();
  await gateway.enrollIdentity('fixture-login');
  const challenge = gateway.issueChallenge(call);
  const proof = f.makeProof(challenge);
  const stopped = await dispatchBoundary(f, proof);
  const operationId = gateway.readAudit(challenge).operationId;
  assert.equal(gateway.readDelivery(operationId).state, 'accepted');
  stopped.child.kill('SIGKILL');
  await stopped.exited;
  gateway.close();
  const reopened = f.open();
  try {
    const cancelled = reopened.cancelDeliveryBeforeDispatch(operationId);
    assert.equal(cancelled.state, 'cancelled-before-dispatch');
    assert.equal(cancelled.receiptDigest, null);
    assert.deepEqual(reopened.cancelDeliveryBeforeDispatch(operationId), cancelled);
    assert.deepEqual(await reopened.reconcileDelivery(operationId), cancelled);
    assert.deepEqual(reopened.listUnresolvedDeliveries(), []);
    assert.equal(reopened.readAudit(challenge).downstreamResponseObserved, undefined);
    await assert.rejects(reopened.invoke(call, proof), /challenge/i);
    assert.equal(f.forwarded.length, 0);
    assert.throws(() => reopened.cancelDeliveryBeforeDispatch('00'.repeat(32)), /unknown delivery/i);
  } finally { reopened.close(); }
});

test('cancellation prevents a live process paused immediately before dispatch', { timeout: 15_000 }, async t => {
  const f = fixture(t);
  const gateway = f.open();
  t.after(() => gateway.close());
  await gateway.enrollIdentity('fixture-login');
  const challenge = gateway.issueChallenge(call);
  const stopped = await dispatchBoundary(f, f.makeProof(challenge));
  t.after(() => stopped.child.kill());
  const operationId = gateway.readAudit(challenge).operationId;
  assert.equal(gateway.cancelDeliveryBeforeDispatch(operationId).state, 'cancelled-before-dispatch');
  stopped.child.stdin.end('g');
  const result = await stopped.exited;
  assert.equal(result.code, 0, result.stderr);
  assert.match(result.output, /refused:Delivery claim failed/);
  assert.equal(gateway.readDelivery(operationId).state, 'cancelled-before-dispatch');
});

test('refuses cancellation after dispatch and preserves the observed response', async t => {
  const f = fixture(t);
  const gateway = f.open();
  t.after(() => gateway.close());
  await gateway.enrollIdentity('fixture-login');
  const challenge = gateway.issueChallenge(call);
  const result = await gateway.invoke(call, f.makeProof(challenge));
  const before = gateway.readDelivery(result.audit.operationId);
  assert.throws(() => gateway.cancelDeliveryBeforeDispatch(result.audit.operationId), /claimed for dispatch/i);
  assert.deepEqual(gateway.readDelivery(result.audit.operationId), before);
  assert.equal(f.forwarded.length, 1);
});


test('migrates a legacy delivery constraint while retaining accepted records and response records', { timeout: 15_000 }, async t => {
  const { DatabaseSync } = await import('node:sqlite');
  const f = fixture(t);
  const gateway = f.open();
  await gateway.enrollIdentity('fixture-login');
  const completedChallenge = gateway.issueChallenge(call);
  const completed = await gateway.invoke(call, f.makeProof(completedChallenge));
  const challenge = gateway.issueChallenge(call);
  const stopped = await dispatchBoundary(f, f.makeProof(challenge));
  const operationId = gateway.readAudit(challenge).operationId;
  stopped.child.kill('SIGKILL');
  await stopped.exited;
  gateway.close();
  const legacy = new DatabaseSync(f.filename);
  const rows = legacy.prepare('SELECT * FROM mcp_delivery').all();
  legacy.exec(`
    DROP TABLE mcp_delivery;
    CREATE TABLE mcp_delivery (
      operation_id TEXT PRIMARY KEY, challenge TEXT NOT NULL UNIQUE REFERENCES challenge(nonce),
      state TEXT NOT NULL CHECK (state IN ('accepted', 'dispatching', 'unknown',
        'response-observed', 'confirmed-applied', 'confirmed-not-applied')),
      receipt_digest TEXT
    ) STRICT;
    CREATE INDEX mcp_delivery_state ON mcp_delivery(state, operation_id);
  `);
  const insert = legacy.prepare('INSERT INTO mcp_delivery VALUES (?, ?, ?, ?)');
  for (const row of rows) insert.run(row.operation_id, row.challenge, row.state, row.receipt_digest);
  legacy.close();
  const migrated = f.open();
  try {
    assert.equal(migrated.readDelivery(completed.audit.operationId).state, 'response-observed');
    assert.equal(migrated.cancelDeliveryBeforeDispatch(operationId).state, 'cancelled-before-dispatch');
    assert.equal(migrated.readAudit(challenge).operationId, operationId);
  } finally { migrated.close(); }
  const reopened = f.open();
  try {
    assert.equal(reopened.readDelivery(operationId).state, 'cancelled-before-dispatch');
    assert.equal(reopened.readDelivery(completed.audit.operationId).state, 'response-observed');
  } finally { reopened.close(); }
});

test('separate cancellation and dispatch processes race to one terminal winner', { timeout: 30_000 }, async t => {
  const { spawn } = await import('node:child_process');
  for (let iteration = 0; iteration < 6; iteration++) {
    const f = fixture(t);
    const gateway = f.open();
    try {
      await gateway.enrollIdentity('fixture-login');
      const challenge = gateway.issueChallenge(call);
      const stopped = await dispatchBoundary(f, f.makeProof(challenge));
      t.after(() => stopped.child.kill());
      const operationId = gateway.readAudit(challenge).operationId;
      const canceller = spawn(process.execPath, ['--input-type=module', '-e', `
        import { readSync, writeSync } from 'node:fs';
        import { openPairingGateway } from 'kya-evidence/pairing/mcp-gateway';
        const gateway = openPairingGateway(process.argv[1], {});
        writeSync(1, 'ready\\n');
        readSync(0, Buffer.alloc(1), 0, 1, null);
        try { writeSync(1, gateway.cancelDeliveryBeforeDispatch(process.argv[2]).state + '\\n'); }
        catch (error) { writeSync(1, 'refused:' + error.message + '\\n'); }
        finally { gateway.close(); }
      `, f.filename, operationId], { cwd: new URL('..', import.meta.url), stdio: ['pipe', 'pipe', 'pipe'] });
      t.after(() => canceller.kill());
      let output = '';
      let stderr = '';
      let readyResolve;
      const ready = new Promise(resolve => { readyResolve = resolve; });
      canceller.stdout.on('data', data => { output += data; if (output.includes('ready\n')) readyResolve(); });
      canceller.stderr.on('data', data => { stderr += data; });
      const cancelled = new Promise((resolve, reject) => {
        canceller.on('error', reject);
        canceller.on('exit', code => resolve(code));
      });
      await ready;
      // Release competing processes together, alternating the release order.
      const children = iteration % 2 ? [stopped.child, canceller] : [canceller, stopped.child];
      for (const child of children) child.stdin.end('g');
      const [dispatch, cancellationCode] = await Promise.all([stopped.exited, cancelled]);
      assert.equal(dispatch.code, 0, dispatch.stderr);
      assert.equal(cancellationCode, 0, stderr);
      const delivery = gateway.readDelivery(operationId);
      if (delivery.state === 'cancelled-before-dispatch') {
        assert.match(output, /cancelled-before-dispatch/);
        assert.match(dispatch.output, /refused:Delivery claim failed/);
        assert.equal(existsSync(f.filename + '.forwarded'), false);
        assert.equal(delivery.receiptDigest, null);
      } else {
        assert.equal(delivery.state, 'response-observed');
        assert.match(output, /refused:Delivery already claimed for dispatch/);
        assert.match(dispatch.output, /forwarded/);
        assert.equal(readFileSync(f.filename + '.forwarded', 'utf8'), 'once');
      }
      assert.deepEqual(gateway.listUnresolvedDeliveries(), []);
    } finally { gateway.close(); }
  }
});
