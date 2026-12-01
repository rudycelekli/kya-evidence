import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { createServer } from 'node:http';
import { test } from 'node:test';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { CallToolRequestSchema, ListToolsRequestSchema } from '@modelcontextprotocol/sdk/types.js';
import { digest } from '../../src/index.mjs';
import { openPilotMcp } from './hosted-adapters.mjs';

test('authenticated MCP transport forwards the pinned tool and refuses a modified schema before dispatch', async () => {
  let inputSchema = {
    type: 'object', properties: { path: { type: 'string', minLength: 1 } },
    required: ['path'], additionalProperties: false,
  };
  const calls = [];
  const sdk = new Server({ name: 'fixture-tool', version: '1' }, { capabilities: { tools: {} } });
  sdk.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [{ name: 'read_fixture', inputSchema }] }));
  sdk.setRequestHandler(CallToolRequestSchema, async ({ params }) => {
    calls.push(params);
    return { content: [{ type: 'text', text: 'fixture response' }] };
  });
  const transport = new StreamableHTTPServerTransport({
    sessionIdGenerator: randomUUID, enableJsonResponse: true,
  });
  await sdk.connect(transport);
  const http = createServer((req, res) => {
    if (req.headers.authorization !== 'Bearer synthetic-token') return res.writeHead(401).end();
    return transport.handleRequest(req, res);
  });
  await new Promise(resolve => http.listen(0, '127.0.0.1', resolve));
  let adapter;
  try {
    const pinned = 'https://tool.example.test/mcp';
    const local = 'http://127.0.0.1:' + http.address().port + '/mcp';
    adapter = await openPilotMcp({ url: pinned, tool: 'read_fixture', schemaDigest: digest(inputSchema) }, {
      server: 'test:tools', revision: '01'.repeat(32), bearer: 'synthetic-token',
      networkFetch(input, init) {
        assert.equal(String(input), pinned);
        assert.equal(init.redirect, 'error');
        return fetch(local, init);
      },
    });
    const request = { method: 'tools/call', params: { name: 'read_fixture', arguments: { path: 'synthetic' } } };
    await assert.rejects(adapter.forward('other:tools', '01'.repeat(32), request), /approved pilot route/);
    const approvedSchema = inputSchema;
    inputSchema = { ...inputSchema, required: [] };
    await assert.rejects(adapter.forward('test:tools', '01'.repeat(32), request), /approved schema/);
    assert.deepEqual(calls, []);
    inputSchema = approvedSchema;
    for (const args of [{}, { path: 4 }, { path: '' }, { path: 'synthetic', extra: true }]) {
      await assert.rejects(adapter.forward('test:tools', '01'.repeat(32), {
        ...request, params: { ...request.params, arguments: args },
      }), /arguments do not satisfy/i);
    }
    assert.deepEqual(calls, []);
    const response = await adapter.forward('test:tools', '01'.repeat(32), request);
    assert.deepEqual(response.content, [{ type: 'text', text: 'fixture response' }]);
    assert.deepEqual(calls, [request.params]);
  } finally {
    await adapter?.close();
    await sdk.close();
    http.closeAllConnections();
    await new Promise(resolve => http.close(resolve));
  }
});

test('pilot runner pins the enrolled subject and Passport and returns only outcome digests', async t => {
  const { generateKeyPairSync } = await import('node:crypto');
  const { mkdtempSync, readFileSync, rmSync, writeFileSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { runPilot } = await import('./hosted-pilot.mjs');
  const { oidcEnrollmentNonce } = await import('../../src/pairing/oidc-enrollment.mjs');
  const { passportId, passportPublicKey, signPassportEvent } = await import('../../src/passport/index.mjs');
  const { openPassportRegistry } = await import('../../src/passport/registry.mjs');
  const dir = mkdtempSync(join(tmpdir(), 'kya-hosted-fixture-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const paths = name => join(dir, name);
  const settings = {
    oidc: { issuer: 'https://id.example.test/tenant', clientId: 'test-client', callback: 'https://gateway.example.test/callback',
      authentication: 'none', credentialRef: null, testIdentityRef: 'pilot:user' },
    gateway: { url: 'https://gateway.example.test', registry: 'https://registry.example.test',
      deploymentRef: 'pilot:deploy', storageRef: 'pilot:sqlite' },
    mcp: { url: 'https://tool.example.test/mcp', transport: 'streamable-http', tool: 'read',
      schemaDigest: digest({ type: 'object' }), credentialRef: null, testCaseRef: 'pilot:case', receiptRef: null },
  };
  const manifest = JSON.parse(readFileSync(new URL('../../examples/manifest.json', import.meta.url)));
  manifest.issuedAt = new Date(Date.now() - 30_000).toISOString();
  manifest.expiresAt = new Date(Date.now() + 300_000).toISOString();
  writeFileSync(paths('manifest.json'), JSON.stringify(manifest));
  const [controller, principal, agent] = ['controller', 'principal', 'agent'].map(name => {
    const { privateKey } = generateKeyPairSync('ed25519');
    writeFileSync(paths(name + '.pem'), privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
    return privateKey;
  });
  const event = {
    schema: 'kya.passport-event/v1', operation: 'register', registry: settings.gateway.registry, previous: null,
    agentId: manifest.agent.id, principalId: manifest.principal.id, manifestDigest: digest(manifest),
    controllerPublicKey: passportPublicKey(controller), agentPublicKey: passportPublicKey(agent),
  };
  event.passportId = passportId(event);
  const registry = openPassportRegistry(paths('registry.sqlite'), settings.gateway.registry);
  const registered = registry.append({ event, controllerSignature: signPassportEvent(event, controller),
    agentSignature: signPassportEvent(event, agent) });
  registry.close();
  const expected = { content: [{ type: 'text', text: 'fixture output' }] };
  const inputs = {
    expectedSubject: 'synthetic-user', callbackPort: 7338, gatewayDatabase: paths('gateway.sqlite'),
    registryDatabase: paths('registry.sqlite'), passportId: registered.passportId, manifestFile: paths('manifest.json'),
    principalKeyFile: paths('principal.pem'), agentKeyFile: paths('agent.pem'), previousPrincipalKeyId: null,
    server: 'pilot:server', permission: 'read', arguments: { path: 'fixture' }, expectedResultDigest: digest(expected),
  };
  let subject = 'different-user';
  const forwarded = [];
  let mutateSubject = false;
  let connections = 0;
  const adapters = {
    login(oidc, intent) {
      const now = Math.floor(Date.now() / 1000);
      return { idToken: 'local-adapter-fixture', claims: {
        iss: oidc.issuer, aud: oidc.clientId, sub: subject, nonce: oidcEnrollmentNonce(intent),
        iat: now, exp: now + 60, auth_time: now,
      } };
    },
    connect() {
      connections++;
      if (mutateSubject) inputs.expectedSubject = subject;
      return {
        forward(server, revision, request, { operationId }) {
          forwarded.push({ server, revision, request, operationId });
          return expected;
        },
        close() {},
      };
    },
  };
  await assert.rejects(runPilot(settings, inputs, adapters), /unexpected pilot identity/i);
  mutateSubject = true;
  const approvedSubject = inputs.expectedSubject;
  await assert.rejects(runPilot(settings, inputs, adapters), /unexpected pilot identity/i);
  inputs.expectedSubject = approvedSubject;
  mutateSubject = false;
  assert.deepEqual(forwarded, []);
  const beforeInvalidKey = connections;
  await assert.rejects(runPilot(settings, { ...inputs, principalKeyFile: inputs.agentKeyFile }, adapters), /keys must differ/i);
  assert.equal(connections, beforeInvalidKey);

  let getterRead = false;
  const accessor = { ...inputs };
  Object.defineProperty(accessor, 'expectedSubject', { enumerable: true, get() { getterRead = true; return approvedSubject; } });
  await assert.rejects(runPilot(settings, accessor, adapters), /accessor/i);
  assert.equal(getterRead, false);

  subject = inputs.expectedSubject;
  const result = await runPilot(settings, inputs, adapters);
  assert.equal(result.resultMatched, true);
  assert.equal(result.passportHead, registered.head);
  assert.equal(result.operationId, forwarded[0].operationId);
  assert.equal(result.resultDigest, inputs.expectedResultDigest);
  assert.deepEqual(forwarded[0].request.params, { name: 'read', arguments: inputs.arguments });
  assert.deepEqual(Object.keys(result).sort(), ['operationId', 'passportHead', 'requestDigest', 'resultDigest', 'resultMatched'].sort());
});

for (const fixture of [
  { name: 'oversized tool discovery', schema: { type: 'object' }, oversizedDiscovery: true,
    rejected: /exceeds byte limit/ },
  { name: 'oversized tool response', schema: { type: 'object' }, valid: {}, invalid: [], oversizedResponse: true },
  { name: 'unsupported dialect', schema: { type: 'object', $schema: 'https://example.test/custom' },
    rejected: /Unsupported pilot JSON Schema dialect/ },
  { name: 'unknown schema keyword', schema: { type: 'object', customValidation: true },
    rejected: /unknown keyword/ },
  { name: 'external reference', schema: { type: 'object', properties: { value: { $ref: 'https://example.test/external' } } },
    rejected: /resolve reference/ },
  {
    name: 'Draft 2020-12 composition',
    schema: {
      type: 'object',
      allOf: [{ properties: {
        mode: { const: 'read' },
        path: { type: 'string' },
        bounds: { type: 'array', prefixItems: [{ type: 'integer' }, { type: 'integer' }],
          items: false, minItems: 2 },
      }, required: ['mode', 'path', 'bounds'] }],
      unevaluatedProperties: false,
    },
    valid: { mode: 'read', path: 'synthetic.txt', bounds: [1, 10] },
    invalid: [
      { mode: 'write', path: 'synthetic.txt', bounds: [1, 10] },
      { mode: 'read', path: 'synthetic.txt', bounds: [1, '10'] },
      { mode: 'read', path: 'synthetic.txt', bounds: [1, 10, 20] },
      { mode: 'read', path: 'synthetic.txt', bounds: [1, 10], other: true },
    ],
  },
  {
    name: 'explicit Draft 7 references and formats',
    schema: {
      $schema: 'https://json-schema.org/draft-07/schema#',
      type: 'object',
      definitions: { email: { type: 'string', format: 'email' } },
      properties: { email: { $ref: '#/definitions/email' }, count: { type: 'integer', default: 1 } },
      required: ['email', 'count'], additionalProperties: false,
    },
    valid: { email: 'fixture@example.test', count: 1 },
    invalid: [
      { email: 'invalid email', count: 1 },
      { email: 'fixture@example.test' },
      { email: 'fixture@example.test', count: '1' },
    ],
  },
]) {
  test((fixture.rejected || fixture.oversizedResponse ? 'adapter refuses ' : 'approved schema validates ') + fixture.name, async () => {
    const calls = [];
    const sdk = new Server({ name: 'dialect-fixture', version: '1' }, { capabilities: { tools: {} } });
    sdk.setRequestHandler(ListToolsRequestSchema, async () => ({ tools: [{ name: 'fixture', inputSchema: fixture.schema,
      ...(fixture.oversizedDiscovery ? { description: 'x'.repeat(1_048_577) } : {}) }] }));
    sdk.setRequestHandler(CallToolRequestSchema, async ({ params }) => {
      calls.push(params.arguments);
      return { content: [{ type: 'text', text: fixture.oversizedResponse ? 'x'.repeat(1_048_577) : 'fixture' }] };
    });
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: randomUUID, enableJsonResponse: true });
    await sdk.connect(transport);
    const http = createServer((request, response) => transport.handleRequest(request, response));
    await new Promise(resolve => http.listen(0, '127.0.0.1', resolve));
    let adapter;
    try {
      const endpoint = 'https://tool.example.test/mcp';
      const local = 'http://127.0.0.1:' + http.address().port + '/mcp';
      if (fixture.rejected) {
        await assert.rejects(openPilotMcp({ url: endpoint, tool: 'fixture', schemaDigest: digest(fixture.schema) }, {
          server: 'fixture:server', revision: '42'.repeat(32),
          networkFetch: (_input, init) => fetch(local, init),
        }), fixture.rejected);
        assert.deepEqual(calls, []);
        return;
      }
      adapter = await openPilotMcp({ url: endpoint, tool: 'fixture', schemaDigest: digest(fixture.schema) }, {
        server: 'fixture:server', revision: '42'.repeat(32),
        networkFetch: (_input, init) => fetch(local, init),
      });
      for (const argumentsValue of fixture.invalid) {
        const before = structuredClone(argumentsValue);
        await assert.rejects(adapter.forward('fixture:server', '42'.repeat(32), {
          method: 'tools/call', params: { name: 'fixture', arguments: argumentsValue },
        }), /arguments do not satisfy/i);
        assert.deepEqual(argumentsValue, before);
      }
      assert.deepEqual(calls, []);
      const forwarding = adapter.forward('fixture:server', '42'.repeat(32), {
        method: 'tools/call', params: { name: 'fixture', arguments: fixture.valid },
      });
      if (fixture.oversizedResponse) await assert.rejects(forwarding, /exceeds byte limit/);
      else await forwarding;
      assert.deepEqual(calls, [fixture.valid]);
    } finally {
      await adapter?.close();
      await sdk.close();
      http.closeAllConnections();
      await new Promise(resolve => http.close(resolve));
    }
  });
}
