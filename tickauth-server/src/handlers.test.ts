import { beforeEach, expect, it } from 'vitest';
import { bytesToHex, createCceChallenge, createChallenge, generateEd25519Keypair, signChallenge,
  verifyCceCapsuleIntegrity, verifyCceCapsuleSignature, type TickAuthIdentity } from '@nextera.one/tickauth-sdk';
import { createCceChallengeHandler, createCceProofHandler, createVerifyHandler, InMemoryCapsuleStore, InMemoryCceChallengeStore } from './index';

let issuer: TickAuthIdentity, client: TickAuthIdentity;
async function identity(kid: string): Promise<TickAuthIdentity> {
  const pair = await generateEd25519Keypair(); return { alg: 'ed25519', kid, privateKeyHex: bytesToHex(pair.privateKey), publicKeyHex: bytesToHex(pair.publicKey), createdAt: new Date().toISOString() };
}
beforeEach(async () => { issuer = await identity('issuer'); client = await identity('client'); });
async function fixture() {
  const challengeStore = new InMemoryCceChallengeStore();
  const challenge = createCceChallenge({ sub: 'test:user', kid: 'client', intent: 'documents.read', audience: 'test:documents', mode: 'AGENT',
    scope: ['read', 'list'], constraints: { max_payload_bytes: 2048, country_allow: ['JO','DE'] }, policyHash: 'policy:read' });
  await challengeStore.put(challenge); const proof = await signChallenge(challenge, client);
  const handler = createCceProofHandler({ challengeStore, issuerIdentity: issuer, resolveTrustedSubjectKey: async () => client.publicKeyHex, includeCapsuleInResponse: true });
  return { challengeStore, challenge, proof, handler };
}
it('requires a trusted resolver unless a host explicitly opts into a prototype self-asserted key policy', () => {
  expect(() => createCceProofHandler({ challengeStore: new InMemoryCceChallengeStore(), issuerIdentity: issuer })).toThrow('trusted');
});
it.each([
  { scope: ['admin'] }, { constraints: { max_payload_bytes: 8192 } },
  { constraints: { country_allow: ['US'] } }, { policyHash: 'policy:admin' },
  { ttlSeconds: 3600 }, { ttlSeconds: -1 }, { ttlSeconds: 0.5 }, { mode: 'SESSION' },
])('rejects request widening before consuming the signed challenge: %j', async override => {
  const { handler, proof, challenge, challengeStore } = await fixture();
  expect(await handler({ proof, ...override })).toMatchObject({ status: 400, body: { ok: false, error: 'POLICY_EXCEEDED' } });
  expect(await challengeStore.getLifecycle(challenge.id)).toMatchObject({ status: 'active' });
  expect(await handler({ proof })).toMatchObject({ status: 200, body: { ok: true } });
});
it('issues an authentic capsule for equal or narrower bounds and preserves unmentioned constraints', async () => {
  const { handler, proof, challenge } = await fixture();
  const result = await handler({ proof, scope: ['read'], constraints: { max_payload_bytes: 1024 }, ttlSeconds: 15 });
  expect(result.status).toBe(200); const capsule = result.body.capsule!;
  expect(capsule).toMatchObject({ challenge_id: challenge.id, scope: ['read'], constraints: { max_payload_bytes: 1024, country_allow: ['JO','DE'] }, policy_hash: 'policy:read', mode: 'SINGLE_USE' });
  expect(capsule.exp - capsule.iat).toBe(15); expect(verifyCceCapsuleIntegrity(capsule)).toBe(true);
  expect(await verifyCceCapsuleSignature(capsule, issuer.publicKeyHex)).toBe(true);
});
it('allows only one successful response when two valid requests race the atomic challenge claim', async () => {
  const { handler, proof } = await fixture();
  const results = await Promise.all([handler({ proof }), handler({ proof })]);
  expect(results.map(x => x.status).sort()).toEqual([200,409]);
});
it('does not consume a challenge when issuer signing fails', async () => {
  const { proof, challenge, challengeStore } = await fixture();
  const broken = createCceProofHandler({ challengeStore, issuerIdentity: { ...issuer, privateKeyHex: 'invalid' }, resolveTrustedSubjectKey: async () => client.publicKeyHex });
  await expect(broken({ proof })).rejects.toThrow();
  expect(await challengeStore.getLifecycle(challenge.id)).toMatchObject({ status: 'active' });
});
it('uses the patched workspace SDK through the real verification handler', async () => {
  const challenge = createChallenge({ action: 'documents.read', mode: 'AGENT' }); const proof = await signChallenge(challenge, client);
  const handler = createVerifyHandler({ publicKeyHex: client.publicKeyHex });
  expect(await handler(proof)).toMatchObject({ status: 200 });
  expect(await handler({ ...proof, sig: { ...proof.sig, sigHex: proof.sig.sigHex.toUpperCase() } })).toMatchObject({ status: 409, body: { error: 'REPLAY_DETECTED' } });
});
it('rejects malformed JSON requests as 400 without invoking signing or issuing authority', async () => {
  const store = new InMemoryCceChallengeStore(); const create = createCceChallengeHandler({ store });
  for (const body of [null, [], {}, { sub: 7, kid: 'k', intent: 'read', audience: 'a' }, { sub: 's', kid: 'k', intent: 'read', audience: 'a', windowMs: -1 }])
    expect((await create(body)).status).toBe(400);
});
it('capsule stores detach caller references and remove stale lifecycle state on eviction', async () => {
  const store = new InMemoryCapsuleStore({ maxSize: 1 });
  const challenge = createChallenge({ action: 'read', mode: 'AGENT' }); const proof = await signChallenge(challenge, client);
  const handler = createVerifyHandler({ publicKeyHex: client.publicKeyHex, includeCapsuleInResponse: true });
  const result = await handler(proof); const capsule = result.body.capsule as import('@nextera.one/tickauth-sdk').TickAuthCapsule;
  await store.put(capsule); capsule.intent.action = 'modified';
  const first = (await store.get(capsule.capsule_id))!; expect(first.intent.action).toBe('read'); first.intent.action = 'also-modified';
  expect((await store.get(capsule.capsule_id))!.intent.action).toBe('read'); await store.revoke(capsule.capsule_id);
  await store.put({ ...first, capsule_id: 'cps_b3_other' }); await store.put(first);
  expect(await store.getLifecycle(first.capsule_id)).toMatchObject({ status: 'active' });
});
it('challenge store detaches both issuer and reader objects', async () => {
  const { challengeStore, challenge } = await fixture(); const originalEnd = challenge.window.tickEnd;
  challenge.window.tickEnd = 0; const copy = (await challengeStore.get(challenge.id))!; expect(copy.window.tickEnd).toBe(originalEnd);
  copy.window.tickEnd = 1; expect((await challengeStore.get(challenge.id))!.window.tickEnd).toBe(originalEnd);
});
