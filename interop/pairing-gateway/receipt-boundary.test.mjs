import assert from 'node:assert/strict';
import { createPrivateKey, sign } from 'node:crypto';
import { test } from 'node:test';
import { digest } from '../../src/shared/canonical.mjs';
import { passportPublicKey } from '../../src/passport/index.mjs';
import { receiptBytes, receiptObserver, verifyDownstreamReceipt } from './downstream-receipts.mjs';

// Public synthetic seed for replaying the same signed fixture across revisions.
const privateKey = createPrivateKey({
  key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, 95)]),
  format: 'der', type: 'pkcs8',
});
const publicKey = passportPublicKey(privateKey);
const routeRevision = digest('route');
const profile = { url: 'https://receipts.example.test/status', publicKey, credentialRef: null };
const original = {
  operationId: digest('operation'), requestDigest: digest('original request'), routeRevision,
  server: 'pilot:tool', tool: 'read',
};
function signedReceipt(delivery) {
  const receipt = {
    schema: 'kya.mcp-receipt/v1', operationId: delivery.operationId,
    requestDigest: delivery.requestDigest, routeRevision: delivery.routeRevision, outcome: 'confirmed-applied',
  };
  return { receipt, signature: sign(null, receiptBytes(receipt), privateKey).toString('base64url') };
}

test('receipt lookup holds its original delivery binding across an asynchronous fetch', async () => {
  let respond;
  const delivery = { ...original };
  const observer = receiptObserver(profile, {
    server: original.server, tool: original.tool, routeRevision,
    networkFetch: async () => new Promise(resolve => { respond = resolve; }),
  });
  const result = observer(delivery);
  delivery.requestDigest = digest('substituted request');
  respond(new Response(JSON.stringify(signedReceipt(original))));
  assert.deepEqual(await result, {
    operationId: original.operationId, outcome: 'confirmed-applied', receiptDigest: digest(signedReceipt(original)),
  });
});

test('a pending lookup cannot be redirected to a receipt for a different request', async () => {
  let respond;
  const delivery = { ...original };
  const observer = receiptObserver(profile, {
    server: original.server, tool: original.tool, routeRevision,
    networkFetch: async () => new Promise(resolve => { respond = resolve; }),
  });
  const result = observer(delivery);
  delivery.requestDigest = digest('substituted request');
  respond(new Response(JSON.stringify(signedReceipt(delivery))));
  await assert.rejects(result, /receipt binding mismatch/i);
});

test('receipt verification refuses executable delivery fields without invoking them', () => {
  let invoked = false;
  const delivery = { ...original };
  Object.defineProperty(delivery, 'requestDigest', { enumerable: true, get() { invoked = true; return original.requestDigest; } });
  assert.throws(() => verifyDownstreamReceipt(signedReceipt(original), delivery, publicKey), /accessor/i);
  assert.equal(invoked, false);
});
