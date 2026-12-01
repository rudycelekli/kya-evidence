// Bounds decoded response bytes, including chunked JSON, SSE and error bodies.
export function boundedHttpFetch(networkFetch, { maxBytes = 1_048_576, timeoutMs = 30_000 } = {}) {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || !Number.isSafeInteger(timeoutMs) || timeoutMs < 1) {
    throw new Error('Invalid HTTP response limits');
  }
  return async (input, init = {}) => {
    const abort = new AbortController();
    const external = init.signal ?? (input instanceof Request ? input.signal : undefined);
    let reader, streamController, finished = false, rejectAbort;
    const aborted = new Promise((_, reject) => { rejectAbort = reject; });
    // A response can finish normally before the abort promise is needed again.
    aborted.catch(() => {});
    const cleanup = () => {
      clearTimeout(timer);
      external?.removeEventListener('abort', onAbort);
    };
    const stop = error => {
      if (finished) return;
      finished = true;
      cleanup();
      abort.abort(error);
      rejectAbort(error);
      streamController?.error(error);
      void reader?.cancel(error).catch(() => {});
    };
    const onAbort = () => stop(external.reason ?? new Error('HTTP request aborted'));
    const timer = setTimeout(() => stop(new Error('MCP HTTP response deadline exceeded')), timeoutMs);
    external?.addEventListener('abort', onAbort, { once: true });
    if (external?.aborted) onAbort();
    try {
      if (abort.signal.aborted) throw abort.signal.reason;
      const pending = Promise.resolve(networkFetch(input, { ...init, signal: abort.signal }));
      // Even a custom fetch that ignores abort must not retain a late body.
      void pending.then(response => {
        if (finished) void response.body?.cancel().catch(() => {});
      }, () => {});
      const response = await Promise.race([pending, aborted]);
      const declared = response.headers.get('content-length');
      if (declared !== null && /^\d+$/.test(declared) && Number(declared) > maxBytes) {
        void response.body?.cancel().catch(() => {});
        throw new Error('MCP HTTP response exceeds byte limit');
      }
      if (!response.body) {
        finished = true;
        cleanup();
        return response;
      }
      reader = response.body.getReader();
      let bytes = 0;
      const body = new ReadableStream({
        start(controller) { streamController = controller; },
        async pull(controller) {
          try {
            const next = await reader.read();
            if (finished) return;
            if (next.done) {
              finished = true;
              cleanup();
              controller.close();
              return;
            }
            bytes += next.value.byteLength;
            if (bytes > maxBytes) throw new Error('MCP HTTP response exceeds byte limit');
            controller.enqueue(next.value);
          } catch (error) { stop(error); }
        },
        cancel(reason) {
          if (finished) return;
          finished = true;
          cleanup();
          const cancelling = reader.cancel(reason);
          abort.abort(reason);
          return cancelling.catch(() => {});
        },
      });
      return new Response(body, { status: response.status, statusText: response.statusText, headers: response.headers });
    } catch (error) {
      stop(error);
      throw error;
    }
  };
}
