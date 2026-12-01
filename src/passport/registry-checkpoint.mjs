import { createPrivateKey, KeyObject, sign, verify } from 'node:crypto';
import { canonical, digest, exactKeys, insist } from '../shared/canonical.mjs';
import { hash, keyId, publicKeyObject, text, timestamp, validatePublicPem } from '../identity/domain/services/validation.mjs';
import { verifyPassportRegistryLookup } from './registry-proof.mjs';

const schema = 'kya.registry-checkpoint/v1';

export function registryCheckpointBytes(checkpoint) {
  return Buffer.from('kya.registry-checkpoint/v1\n' + canonical(checkpoint), 'utf8');
}

export function registryWitnessBytes(checkpoint) {
  return Buffer.from('kya.registry-witness/v1\n' + canonical(checkpoint), 'utf8');
}

export function signRegistryStatement(bytes, privateKey) {
  const key = privateKey instanceof KeyObject ? privateKey : createPrivateKey(privateKey);
  insist(key.type === 'private' && key.asymmetricKeyType === 'ed25519', 'Expected Ed25519 private key');
  return sign(null, bytes, key).toString('base64url');
}

export function verifyRegistrySignature(bytes, signature, pem) {
  validatePublicPem(pem);
  insist(typeof signature === 'string' && /^[A-Za-z0-9_-]{86}$/.test(signature), 'Invalid registry signature');
  const raw = Buffer.from(signature, 'base64url');
  insist(raw.toString('base64url') === signature && verify(null, bytes, publicKeyObject(pem), raw),
    'Invalid registry signature');
}

export function verifyRegistryCheckpoint(input, { registry, originPublicKey }, now) {
  const signed = JSON.parse(canonical(input));
  exactKeys(signed, ['checkpoint', 'signature'], 'Signed registry checkpoint');
  const { checkpoint, signature } = signed;
  exactKeys(checkpoint, ['schema', 'registry', 'epoch', 'previous', 'root', 'count', 'issuedAt', 'expiresAt'], 'Registry checkpoint');
  text(registry, 'Registry');
  insist(checkpoint.schema === schema && checkpoint.registry === registry, 'Registry checkpoint mismatch');
  insist(Number.isSafeInteger(checkpoint.epoch) && checkpoint.epoch >= 1, 'Invalid checkpoint epoch');
  if (checkpoint.epoch === 1) insist(checkpoint.previous === null, 'Invalid checkpoint predecessor');
  else hash(checkpoint.previous, 'Checkpoint predecessor');
  hash(checkpoint.root, 'Registry root');
  insist(Number.isInteger(checkpoint.count) && checkpoint.count >= 0 && checkpoint.count <= 1_000_000, 'Invalid registry count');
  const start = timestamp(checkpoint.issuedAt);
  const end = timestamp(checkpoint.expiresAt);
  const time = timestamp(now);
  insist(start <= time && time < end && end - start <= 300_000, 'Checkpoint outside freshness window');
  verifyRegistrySignature(registryCheckpointBytes(checkpoint), signature, originPublicKey);
  return { checkpoint, checkpointDigest: digest(checkpoint) };
}

export function verifyRegistryEndorsements(signed, endorsements, inputTrust, now) {
  const trust = JSON.parse(canonical(inputTrust));
  const { checkpoint, checkpointDigest } = verifyRegistryCheckpoint(signed, trust, now);
  const { witnessPublicKeys, checkpointPin, minimumEpoch = 1 } = trust;
  insist(Number.isSafeInteger(minimumEpoch) && minimumEpoch >= 1 && checkpoint.epoch >= minimumEpoch,
    'Checkpoint predates witness roster');
  if (checkpointPin !== undefined) {
    exactKeys(checkpointPin, ['epoch', 'checkpointDigest'], 'Registry checkpoint pin');
    hash(checkpointPin.checkpointDigest, 'Pinned checkpoint digest');
    insist(Number.isSafeInteger(checkpointPin.epoch) && checkpointPin.epoch >= 1
      && (checkpoint.epoch > checkpointPin.epoch
        || (checkpoint.epoch === checkpointPin.epoch && checkpointDigest === checkpointPin.checkpointDigest)),
    'Registry checkpoint rolled back or forked');
  }
  insist(Array.isArray(witnessPublicKeys) && witnessPublicKeys.length >= 2 && witnessPublicKeys.length <= 16
    && Array.isArray(endorsements) && endorsements.length === witnessPublicKeys.length, 'Witness set incomplete');
  const pinned = new Map();
  const origin = keyId(trust.originPublicKey);
  for (const pem of witnessPublicKeys) {
    validatePublicPem(pem);
    const id = keyId(pem);
    insist(id !== origin && !pinned.has(id), 'Witness keys must be distinct');
    pinned.set(id, pem);
  }
  const witnessBytes = registryWitnessBytes(checkpoint);
  for (const proof of JSON.parse(canonical(endorsements))) {
    exactKeys(proof, ['witnessId', 'checkpointDigest', 'signature'], 'Registry endorsement');
    const key = pinned.get(proof.witnessId);
    insist(key && proof.checkpointDigest === checkpointDigest, 'Registry endorsement mismatch');
    verifyRegistrySignature(witnessBytes, proof.signature, key);
    pinned.delete(proof.witnessId);
  }
  return { checkpoint, checkpointDigest };
}

export function verifyWitnessedLookup(query, proof, signed, endorsements, trust, now) {
  const capturedTrust = JSON.parse(canonical(trust));
  const capturedQuery = JSON.parse(canonical(query));
  const capturedProof = JSON.parse(canonical(proof));
  const { checkpoint, checkpointDigest } = verifyRegistryEndorsements(signed, endorsements, capturedTrust, now);
  return { checkpointDigest, epoch: checkpoint.epoch,
    value: verifyPassportRegistryLookup(capturedQuery, capturedProof, checkpoint.root, checkpoint.count) };
}

// Opt-in continuity policy for a fixed witness roster and an approved anchor.
// Historical links establish ancestry; only the final link supplies freshness.
export function verifyRegistryCheckpointChain(input, inputTrust, now) {
  const trust = JSON.parse(canonical(inputTrust));
  exactKeys(trust, ['registry', 'originPublicKey', 'witnessPublicKeys', 'checkpointPin',
    ...(Object.hasOwn(trust, 'minimumEpoch') ? ['minimumEpoch'] : [])], 'Checkpoint chain trust');
  const chain = JSON.parse(canonical(input));
  insist(Array.isArray(chain) && chain.length >= 1 && chain.length <= 64, 'Invalid checkpoint chain length');
  exactKeys(trust.checkpointPin, ['epoch', 'checkpointDigest'], 'Required checkpoint anchor');
  hash(trust.checkpointPin.checkpointDigest, 'Checkpoint anchor digest');
  insist(Number.isSafeInteger(trust.checkpointPin.epoch) && trust.checkpointPin.epoch >= 1,
    'Invalid checkpoint anchor epoch');
  const time = timestamp(now);
  let pin = trust.checkpointPin;
  let issued = -Infinity;
  let result;
  for (let i = 0; i < chain.length; i++) {
    const entry = chain[i];
    exactKeys(entry, ['signed', 'endorsements'], 'Witnessed checkpoint link');
    const at = entry.signed?.checkpoint?.issuedAt;
    const start = timestamp(at);
    insist(start <= time && start > issued, 'Checkpoint chain issuance out of order');
    result = verifyRegistryEndorsements(entry.signed, entry.endorsements,
      { ...trust, checkpointPin: pin }, i === chain.length - 1 ? now : at);
    const { checkpoint, checkpointDigest } = result;
    insist(i === 0
      ? checkpoint.epoch === pin.epoch && checkpointDigest === pin.checkpointDigest
      : checkpoint.epoch === pin.epoch + 1 && checkpoint.previous === pin.checkpointDigest,
      'Checkpoint chain does not extend pinned checkpoint');
    pin = { epoch: checkpoint.epoch, checkpointDigest };
    issued = start;
  }
  return result;
}

export function verifyWitnessedLookupChain(query, proof, chain, trust, now) {
  const capturedTrust = JSON.parse(canonical(trust));
  const capturedQuery = JSON.parse(canonical(query));
  const capturedProof = JSON.parse(canonical(proof));
  const { checkpoint, checkpointDigest } = verifyRegistryCheckpointChain(chain, capturedTrust, now);
  return { checkpointDigest, epoch: checkpoint.epoch,
    value: verifyPassportRegistryLookup(capturedQuery, capturedProof, checkpoint.root, checkpoint.count) };
}
