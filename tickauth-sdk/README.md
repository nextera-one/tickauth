# @nextera.one/tickauth-sdk

TypeScript/JavaScript SDK for the **TickAuth Temporal Authorization Protocol**.

## Installation

```bash
npm install @nextera.one/tickauth-sdk
```

## Quick Start

```typescript
import {
  createChallenge,
  signChallenge,
  verifyProof,
  generateEd25519Keypair,
  bytesToHex,
  type TickAuthIdentity,
} from '@nextera.one/tickauth-sdk';

// 1. Generate an identity (one-time setup)
const { privateKey, publicKey } = await generateEd25519Keypair();
const identity: TickAuthIdentity = {
  alg: 'ed25519',
  privateKeyHex: bytesToHex(privateKey),
  publicKeyHex: bytesToHex(publicKey),
  createdAt: new Date().toISOString(),
};

// 2. Create a temporal challenge
const challenge = createChallenge({
  action: 'documents.read',
  mode: 'AGENT',
  windowMs: 30000, // 30 second window
});

// 3. Sign the challenge to create a proof
const proof = await signChallenge(challenge, identity);

// 4. Verify the proof
const result = await verifyProof(proof, {
  publicKeyHex: identity.publicKeyHex, // application-established trust in production
  expectedAction: 'documents.read',
  expectedMode: 'AGENT',
});

if (result.ok) {
  console.log('Authorized:', result.clearance);
} else {
  console.error('Denied:', result.error, result.message);
}
```

## TickAuth Modes

| Mode       | Description                           |
| ---------- | ------------------------------------- |
| `PASSKEY`  | Browser passkey mode (WebAuthn-like)  |
| `ATTESTED` | Device attestation mode               |
| `PRESENCE` | Continuous/step-up presence mode      |
| `OFFLINE`  | Offline/airgap mode                   |
| `AGENT`    | Service/agent mode (non-human actors) |

## API Reference

### Challenge Creation

```typescript
createChallenge(options: CreateChallengeOptions): TickAuthChallenge
```

### Proof Signing

```typescript
signChallenge(challenge: TickAuthChallenge, identity: TickAuthIdentity): Promise<TickAuthProof>
```

### Verification

```typescript
verifyProof(proof: TickAuthProof, options?: VerifyOptions): Promise<VerifyResult>
```

## Implementation and trust boundaries

Verification binds signed challenge bytes to a configured trusted key, time
window and replay identity. These checks remain separate from application policy.

The host must bind proofs to its issued challenges and trusted signer, expected
action and assurance policy. Replay scope defaults to one verified proof;
challenge/nonce scope and an atomic persistent replay store are application
choices. In-memory replay state is lost on restart. PRESENCE parent identifiers
are policy inputs, not a check that a session is authentic or active.

The clock is millisecond-based; TPS fields are metadata/type references. Mode
labels alone do not implement WebAuthn or hardware/presence assurance. Standard
capsules are content-addressed evidence; CCE adds issuer-signed JSON claims but
does not encrypt payloads. Review issuer trust, audience, expiry, constraints and
downstream consistency before production integration.

## License

Apache-2.0
