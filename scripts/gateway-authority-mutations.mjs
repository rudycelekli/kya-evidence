import { cp, mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';
import { hashBytes } from '../src/shared/canonical.mjs';
import { checkedMutationRun } from './lib/mutation-failure.mjs';

const root = fileURLToPath(new URL('../', import.meta.url));
const groups = [
  { test: 'test/registry-checkpoint-chain.test.mjs', target: 'src/passport/registry-checkpoint.mjs', mutants: [
    ['checkpoint continuity omitted', text => text.replace(
      '    insist(i === 0\n      ? checkpoint.epoch === pin.epoch && checkpointDigest === pin.checkpointDigest\n      : checkpoint.epoch === pin.epoch + 1 && checkpoint.previous === pin.checkpointDigest,', '    insist(true,')],
    ['untrusted chain captured before policy', text => text.replace('  const chain = JSON.parse(canonical(input));\n', '')
      .replace('export function verifyRegistryCheckpointChain(input, inputTrust, now) {\n  const trust = JSON.parse(canonical(inputTrust));',
        'export function verifyRegistryCheckpointChain(input, inputTrust, now) {\n  const chain = JSON.parse(canonical(input));\n  const trust = JSON.parse(canonical(inputTrust));')],
    ['legacy witness policy snapshot omitted', text => text.replace(
      'export function verifyRegistryEndorsements(signed, endorsements, inputTrust, now) {\n  const trust = JSON.parse(canonical(inputTrust));',
      'export function verifyRegistryEndorsements(signed, endorsements, inputTrust, now) {\n  const trust = inputTrust;')],
    ['legacy mutable lookup query used', text => text.replace(
      'verifyPassportRegistryLookup(capturedQuery, capturedProof, checkpoint.root, checkpoint.count)',
      'verifyPassportRegistryLookup(query, proof, checkpoint.root, checkpoint.count)')],
    ['chain mutable lookup query used', text => {
      const at = text.indexOf('export function verifyWitnessedLookupChain(');
      return text.slice(0, at) + text.slice(at).replace(
        'verifyPassportRegistryLookup(capturedQuery, capturedProof, checkpoint.root, checkpoint.count)',
        'verifyPassportRegistryLookup(query, proof, checkpoint.root, checkpoint.count)');
    }],
  ] },
  { test: 'test/pairing-gateway.test.mjs', target: 'src/pairing/refusal-journal.mjs', mutants: [
    ['refusal row cap omitted', text => text.replaceAll('trim.run(policy.maxEntries);', '')],
    ['shared refusal append budget omitted', text => text.replace('if (writes >= policy.maxPerMinute)', 'if (false)')],
    ['raw error text persisted', text => text.replace('append.run(time, code)', 'append.run(time, String(error))')],
  ] },
];
const results = [];
for (const group of groups) {
  const dir = await mkdtemp(join(tmpdir(), 'kya-authority-controls-'));
  try {
    for (const path of ['src', 'profiles', 'examples']) await cp(join(root, path), join(dir, path), { recursive: true });
    await cp(join(root, 'package.json'), join(dir, 'package.json'));
    await mkdir(join(dir, 'test'));
    await cp(join(root, group.test), join(dir, group.test));
    const run = () => spawnSync(process.execPath, ['--test', '--test-reporter=tap', group.test], {
      cwd: dir, encoding: 'utf8', timeout: 60_000, maxBuffer: 4_000_000,
    });
    const original = await readFile(join(dir, group.target), 'utf8');
    const testSha256 = hashBytes(await readFile(join(dir, group.test)));
    const bindings = { target: group.target, testSha256, originalSourceSha256: hashBytes(original) };
    const emit = record => console.error('KYA_MUTATION_FAILURE ' + JSON.stringify(record));
    const baseline = checkedMutationRun({ phase: 'baseline', control: group.test, bindings, result: run(), emit });
    for (const [name, weaken] of group.mutants) {
      const mutated = weaken(original);
      if (mutated === original) throw new Error('Mutation anchor drift: ' + name);
      await writeFile(join(dir, group.target), mutated);
      const child = run();
      const { counts, killed } = checkedMutationRun({ phase: 'candidate', control: name,
        bindings: { ...bindings, mutantSourceSha256: hashBytes(mutated) }, result: child, baseline, emit });
      if (!killed) throw new Error('Surviving authority mutation: ' + name);
      results.push({ name, killed, baselineTests: baseline.tests, mutantTests: counts.tests,
        failedAssertions: counts.fail, testSha256, originalSourceSha256: hashBytes(original),
        mutantSourceSha256: hashBytes(mutated) });
      await writeFile(join(dir, group.target), original);
    }
  } finally { await rm(dir, { recursive: true, force: true }); }
}
console.log(JSON.stringify({ controls: results.length, results }));
