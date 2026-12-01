import assert from 'node:assert/strict';
import { test } from 'node:test';
import { boundedHttpFetch } from './bounded-http.mjs';

for (const contentType of ['application/json', 'text/event-stream', 'text/plain']) {
  test('caps chunked ' + contentType + ' before accumulation and cancels upstream', async () => {
    let cancelled = false;
    const response = new Response(new ReadableStream({
      pull(controller) { controller.enqueue(new Uint8Array(8)); },
      cancel() { cancelled = true; },
    }), { status: contentType === 'text/plain' ? 500 : 200,
      headers: { 'content-type': contentType, 'content-length': '1' } });
    const limited = boundedHttpFetch(async () => response, { maxBytes: 16, timeoutMs: 1_000 });
    const reply = await limited('https://fixture.example.test');
    await assert.rejects(reply.text(), /exceeds byte limit/);
    assert.equal(cancelled, true);
  });
}

test('preserves exact response bytes and headers at the limit', async () => {
  const data = new TextEncoder().encode('{"value":"é"}');
  const limited = boundedHttpFetch(async () => new Response(data, {
    headers: { 'mcp-session-id': 'fixture', 'content-type': 'application/json' },
  }), { maxBytes: data.length, timeoutMs: 1_000 });
  const reply = await limited('https://fixture.example.test');
  assert.equal(reply.headers.get('mcp-session-id'), 'fixture');
  assert.deepEqual(new Uint8Array(await reply.arrayBuffer()), data);
});

test('refuses an oversized declared length without reading the body', async () => {
  let cancelled = false;
  const limited = boundedHttpFetch(async () => new Response(new ReadableStream({
    cancel() { cancelled = true; },
  }), { headers: { 'content-length': '17' } }), { maxBytes: 16, timeoutMs: 1_000 });
  await assert.rejects(limited('https://fixture.example.test'), /exceeds byte limit/);
  assert.equal(cancelled, true);
});

test('deadline cancels a body stalled after headers', async () => {
  let cancelled = false, signal;
  const limited = boundedHttpFetch(async (_input, init) => {
    signal = init.signal;
    return new Response(new ReadableStream({ cancel() { cancelled = true; } }));
  }, { timeoutMs: 30 });
  const reply = await limited('https://fixture.example.test');
  await assert.rejects(reply.text(), /deadline exceeded/);
  assert.equal(cancelled, true);
  assert.equal(signal.aborted, true);
});

test('deadline bounds headers even if a custom fetch ignores cancellation', async () => {
  let release, cancelled = false;
  const limited = boundedHttpFetch(() => new Promise(resolve => { release = resolve; }), { timeoutMs: 30 });
  await assert.rejects(limited('https://fixture.example.test'), /deadline exceeded/);
  release(new Response(new ReadableStream({ cancel() { cancelled = true; } })));
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(cancelled, true);
});

test('consumer and caller cancellation reach the original body', async () => {
  for (const caller of [false, true]) {
    let cancelled = false;
    const abort = new AbortController();
    const limited = boundedHttpFetch(async () => new Response(new ReadableStream({
      cancel() { cancelled = true; },
    })), { timeoutMs: 1_000 });
    const reply = await limited('https://fixture.example.test', { signal: abort.signal });
    if (caller) {
      const reading = reply.text();
      abort.abort(new Error('fixture abort'));
      await assert.rejects(reading, /fixture abort/);
    } else await reply.body.cancel();
    assert.equal(cancelled, true);
  }
});
