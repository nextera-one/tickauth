import { beforeEach, afterEach, expect, it, vi } from 'vitest';
import { bytesToHex, createChallenge, generateEd25519Keypair, InMemoryAsyncReplayGuard, isProofInWindow,
  ReplayGuard, serializeChallenge, signChallenge, verifyProof, type TickAuthIdentity, type TickAuthProof } from './index';

const NOW = 1_800_000_000_000;
let identity: TickAuthIdentity;
beforeEach(async () => {
  vi.spyOn(Date, 'now').mockReturnValue(NOW);
  const pair = await generateEd25519Keypair();
  identity = { alg: 'ed25519', publicKeyHex: bytesToHex(pair.publicKey), privateKeyHex: bytesToHex(pair.privateKey), createdAt: new Date(NOW).toISOString() };
});
afterEach(() => vi.restoreAllMocks());
async function fixture(mode: 'AGENT' | 'PRESENCE' = 'AGENT', windowMs = 30_000) {
  const challenge = createChallenge({ action: 'documents.read', mode, windowMs });
  const proof = await signChallenge(challenge, identity);
  return { challenge, proof, options: { publicKeyHex: identity.publicKeyHex, replayGuard: new ReplayGuard(), currentTick: NOW } };
}

it('requires a configured trusted key by default', async () => {
  const { proof } = await fixture(); expect(await verifyProof(proof)).toMatchObject({ ok: false, error: 'INVALID_PROOF' });
});
it('does not accept a different unsigned embedded key under a trusted signature', async () => {
  const { proof, options } = await fixture(); expect((await verifyProof(proof, options)).ok).toBe(true);
  const modified = structuredClone(proof); modified.sig.publicKeyHex = '00'.repeat(32);
  expect((await verifyProof(modified, options)).ok).toBe(false);
});
it('normalizes equivalent signature/key hex casing for proof replay identity', async () => {
  const { proof, options } = await fixture(); expect((await verifyProof(proof, options)).ok).toBe(true);
  const alias = structuredClone(proof); alias.sig.sigHex = alias.sig.sigHex.toUpperCase(); alias.sig.publicKeyHex = alias.sig.publicKeyHex.toUpperCase();
  expect(await verifyProof(alias, options)).toMatchObject({ ok: false, error: 'REPLAY_DETECTED' });
});
it('does not let unsigned key IDs or interaction hints create a fresh replay identity', async () => {
  const { proof, options } = await fixture(); expect((await verifyProof(proof, options)).ok).toBe(true);
  expect(await verifyProof({ ...proof, sig: { ...proof.sig, kid: 'other-hint' }, interactionType: 'biometric' }, options)).toMatchObject({ ok: false, error: 'REPLAY_DETECTED' });
});
it.each([-1001, 31_001])('rejects verifier time outside the challenge plus drift (%s)', async offset => {
  const { proof, options } = await fixture();
  expect(await verifyProof(proof, { ...options, currentTick: NOW + offset })).toMatchObject({ ok: false, error: 'OUTSIDE_WINDOW' });
  expect(isProofInWindow(proof, NOW + offset)).toBe(false);
});
it.each([-1000, 31_000])('keeps the documented inclusive drift boundary (%s)', async offset => {
  const { proof, options } = await fixture();
  expect((await verifyProof(proof, { ...options, currentTick: NOW + offset })).ok).toBe(true);
});
it('rejects an expired challenge even when a later in-window signature is recent', async () => {
  const { challenge, options } = await fixture();
  vi.spyOn(Date, 'now').mockReturnValue(NOW + 10_000);
  const proof = await signChallenge(challenge, identity);
  expect(await verifyProof(proof, { ...options, currentTick: NOW + 31_001 })).toMatchObject({ ok: false, error: 'OUTSIDE_WINDOW' });
});
it('does not burn a proof when the parent-context policy rejects it', async () => {
  const { proof, options } = await fixture('PRESENCE');
  expect(await verifyProof(proof, { ...options, requireParentCapsule: true })).toMatchObject({ ok: false, error: 'POLICY_DENIED' });
  expect((await verifyProof(proof, { ...options, requireParentCapsule: true, presenceParentCapsuleId: 'trusted-session-context' })).ok).toBe(true);
});
it('does not claim replay entries before expected action/mode policy passes', async () => {
  const { proof, options } = await fixture();
  expect((await verifyProof(proof, { ...options, expectedAction: 'other.action' })).ok).toBe(false);
  expect((await verifyProof(proof, { ...options, expectedMode: 'PASSKEY' })).ok).toBe(false);
  expect((await verifyProof(proof, options)).ok).toBe(true);
});
it('retains replay state for the full authorization window even with a short configured TTL', async () => {
  const { proof, options } = await fixture('AGENT', 600_000); const replayGuard = new ReplayGuard(10);
  expect((await verifyProof(proof, { ...options, replayGuard })).ok).toBe(true);
  vi.spyOn(Date, 'now').mockReturnValue(NOW + 300_001);
  expect(await verifyProof(proof, { ...options, replayGuard, currentTick: NOW + 300_001 })).toMatchObject({ ok: false, error: 'REPLAY_DETECTED' });
});
it('passes the required retention bound to distributed replay stores', async () => {
  const { proof, options } = await fixture('AGENT', 600_000); const checkAndMark = vi.fn().mockResolvedValue(true);
  expect((await verifyProof(proof, { ...options, asyncReplayGuard: { checkAndMark, remove: vi.fn() } })).ok).toBe(true);
  expect(checkAndMark.mock.calls[0][1]).toBe(601_001);
});
it('the async in-memory adapter also honors the minimum retention period', async () => {
  const guard = new InMemoryAsyncReplayGuard(5); expect(await guard.checkAndMark('key', 100)).toBe(true);
  vi.spyOn(Date, 'now').mockReturnValue(NOW + 99); expect(await guard.checkAndMark('key')).toBe(false);
  vi.spyOn(Date, 'now').mockReturnValue(NOW + 100); expect(await guard.checkAndMark('key')).toBe(true);
});
it('expires standalone replay entries at the exact TTL boundary', () => {
  const guard = new ReplayGuard(100); expect(guard.check('key')).toBe(true);
  vi.spyOn(Date, 'now').mockReturnValue(NOW + 100); expect(guard.hasSeen('key')).toBe(false); expect(guard.size).toBe(0);
});
it('preserves zero tick-index metadata without implying TPS calendar conversion', () => {
  const challenge = createChallenge({ action: 'read', mode: 'AGENT', tickIndex: 0 });
  expect(challenge.tickIndex).toBe(0); expect(challenge.window.tickStart).toBe(0);
});
it('binds own prototype-named JSON extension keys without prototype mutation', async () => {
  const { proof, options } = await fixture(); const original = structuredClone(proof.challenge);
  const extended = { ...original, ctx: JSON.parse('{"__proto__":{"permission":"elevated"},"constructor":"data"}') };
  expect(new TextDecoder().decode(serializeChallenge(extended))).toContain('"__proto__"');
  const plain = { ...original, ctx: { constructor: 'data' } };
  expect(serializeChallenge(plain)).not.toEqual(serializeChallenge(extended));
  const signed = await signChallenge(plain, identity); signed.challenge = extended;
  expect(await verifyProof(signed, options)).toMatchObject({ ok: false, error: 'INVALID_SIGNATURE' });
  expect(({} as Record<string, unknown>).permission).toBeUndefined();
});
it('preserves normal signed canonical bytes', () => {
  const challenge = { z: [3, { b: 2, a: 1 }], a: 'value' };
  expect(new TextDecoder().decode(serializeChallenge(challenge as never))).toBe('{"a":"value","z":[3,{"a":1,"b":2}]}');
});
it.each([null, {}, { v: 9 }, { challenge: {}, sig: {} }, { challenge: null }])('fails closed on malformed input %j without throwing', async value => {
  expect(await verifyProof(value as unknown as TickAuthProof, { publicKeyHex: identity.publicKeyHex })).toMatchObject({ ok: false, error: 'INVALID_PROOF' });
});
it.each([NaN, Infinity, -1, Number.MAX_SAFE_INTEGER])('rejects invalid verifier clocks %s before claiming replay state', async currentTick => {
  const { proof, options } = await fixture();
  expect(await verifyProof(proof, { ...options, currentTick })).toMatchObject({ ok: false, error: 'INVALID_PROOF' });
  expect((await verifyProof(proof, options)).ok).toBe(true);
});
it.each([NaN, Infinity, -1, 0, 0.5, Number.MAX_SAFE_INTEGER])('rejects unusable challenge durations %s', value => {
  expect(() => createChallenge({ action: 'read', mode: 'AGENT', windowMs: value })).toThrow();
});
it.each([NaN, Infinity, -1, 0])('rejects invalid replay TTL %s', value => expect(() => new ReplayGuard(value)).toThrow());
