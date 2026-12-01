import { canonical, exactKeys, insist } from '../shared/canonical.mjs';
import { timestamp } from '../identity/domain/services/validation.mjs';

const codes = new Set(['ENROLLMENT_REFUSED', 'ROTATION_REFUSED', 'CHALLENGE_REFUSED',
  'INVALID_REQUEST', 'ROUTE_REFUSED', 'PAIRING_REFUSED', 'PASSPORT_REFUSED', 'ACCEPTANCE_REFUSED']);

// Operator-only metadata. No caller-controlled identifiers, messages or commitments.
export function refusalJournalPolicy(input) {
  insist(input === undefined || (input !== null && typeof input === 'object' && !Array.isArray(input)), 'Invalid refusal journal policy');
  const policy = { maxEntries: 1000, retentionMs: 86_400_000, maxPerMinute: 120,
    ...(input === undefined ? {} : JSON.parse(canonical(input))) };
  exactKeys(policy, ['maxEntries', 'retentionMs', 'maxPerMinute'], 'Refusal journal policy');
  for (const [name, max] of [['maxEntries', 10_000], ['retentionMs', 2_592_000_000], ['maxPerMinute', 10_000]]) {
    insist(Number.isSafeInteger(policy[name]) && policy[name] >= 1 && policy[name] <= max, 'Invalid refusal journal policy');
  }
  return policy;
}

export function createRefusalJournal(db, policy, clock, write) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS gateway_refusal (
      event_id INTEGER PRIMARY KEY AUTOINCREMENT, occurred INTEGER NOT NULL,
      code TEXT NOT NULL
    ) STRICT;
    CREATE TABLE IF NOT EXISTS gateway_refusal_window (
      singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
      maximum_time INTEGER NOT NULL, window_start INTEGER NOT NULL, writes INTEGER NOT NULL
    ) STRICT;
    INSERT OR IGNORE INTO gateway_refusal_window VALUES (1, -9007199254740991, -9007199254740991, 0);
  `);
  const getWindow = db.prepare('SELECT * FROM gateway_refusal_window WHERE singleton = 1');
  const setWindow = db.prepare('UPDATE gateway_refusal_window SET maximum_time = ?, window_start = ?, writes = ? WHERE singleton = 1');
  const expired = db.prepare('DELETE FROM gateway_refusal WHERE occurred <= ?');
  const trim = db.prepare('DELETE FROM gateway_refusal WHERE event_id NOT IN (SELECT event_id FROM gateway_refusal ORDER BY event_id DESC LIMIT ?)');
  const append = db.prepare('INSERT INTO gateway_refusal (occurred, code) VALUES (?, ?)');
  const rows = db.prepare('SELECT event_id, occurred, code FROM gateway_refusal WHERE event_id > ? ORDER BY event_id LIMIT ?');
  const count = db.prepare('SELECT count(*) AS entries FROM gateway_refusal');
  const failures = new WeakMap();
  const counters = { recorded: 0, rateLimited: 0, unavailable: 0 };
  const now = () => timestamp(clock());
  function prune(time) {
    expired.run(time - policy.retentionMs);
    trim.run(policy.maxEntries);
  }
  function record(error, code) {
    let audit = { code, status: 'unavailable', eventId: null };
    try {
      insist(codes.has(code), 'Unknown refusal reason code');
      audit = write(() => {
        const time = now();
        const previous = getWindow.get();
        insist(time >= previous.maximum_time, 'Refusal journal clock rolled back');
        prune(time);
        const start = time - previous.window_start >= 60_000 ? time : previous.window_start;
        const writes = start === previous.window_start ? previous.writes : 0;
        if (writes >= policy.maxPerMinute) {
          return { code, status: 'rate-limited', eventId: null };
        }
        const inserted = append.run(time, code);
        const eventId = Number(inserted.lastInsertRowid);
        insist(Number.isSafeInteger(eventId), 'Refusal event ID exhausted');
        trim.run(policy.maxEntries);
        setWindow.run(time, start, writes + 1);
        return { code, status: 'recorded', eventId };
      });
    } catch { /* Retain the original authorization refusal even if audit storage fails. */ }
    counters[audit.status === 'recorded' ? 'recorded' : audit.status === 'rate-limited' ? 'rateLimited' : 'unavailable']++;
    if ((typeof error === 'object' && error !== null) || typeof error === 'function') failures.set(error, audit);
  }
  return {
    guard(code, operation) {
      const refused = error => { record(error, typeof code === 'function' ? code() : code); throw error; };
      try {
        const result = operation();
        return result instanceof Promise ? result.catch(refused) : result;
      } catch (error) { return refused(error); }
    },
    refusalAudit(error) {
      const audit = ((typeof error === 'object' && error !== null) || typeof error === 'function') ? failures.get(error) : undefined;
      return audit ? { ...audit } : null;
    },
    listRefusals({ after = 0, limit = 100 } = {}) {
      insist(Number.isSafeInteger(after) && after >= 0 && Number.isInteger(limit) && limit >= 1 && limit <= 100,
        'Invalid refusal pagination');
      return write(() => {
        const time = now(), previous = getWindow.get();
        insist(time >= previous.maximum_time, 'Refusal journal clock rolled back');
        prune(time);
        setWindow.run(time, previous.window_start, previous.writes);
        return rows.all(after, limit).map(row => ({ eventId: row.event_id, occurredAt: new Date(row.occurred).toISOString(), code: row.code }));
      });
    },
    refusalJournalStatus() {
      let retainedEntries = null;
      try { retainedEntries = count.get().entries; } catch { /* Status remains available after storage failure. */ }
      return { ...counters, retainedEntries, policy: { ...policy } };
    },
  };
}
