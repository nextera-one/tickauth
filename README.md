# TickAuth package family

Experimental TypeScript building blocks for signed, time-bounded challenges,
proof verification and capsule evidence. The SDK, CLI and framework-neutral
server helpers have independent versions and component license declarations.

The prepared OPP documentation presence is
<https://tickauth.openat.nextera.one/>. Its deployment status is maintained in the
separate website repository's canonical OPP record. This repository is public;
the legacy website source remains restricted.

## Current focus

Keep the signed challenge → proof → standard capsule flow and its key, action,
time and replay checks. Existing consumers, including SoftID's standard capsule
path, keep their APIs and wire formats. Verifier hardening remains core work;
published packages do not gain unreleased source fixes through documentation.

New CCE issuer/authority services, lifecycle-platform expansion and separate
Needle/tick-profile products are paused. Existing experimental helpers and
research references remain documented, without becoming additional services or
assurance claims. Mode labels do not implement passkeys or device attestation.

## Build the source together

Use Node22.12 or newer. The private root workspace resolves the patched sibling
SDK for CLI/server builds and tests; it does not publish any package.

```sh
npm ci --ignore-scripts
npm run build
npm run typecheck
npm test
```

One root `package-lock.json` replaces the three old independent locks. Those locks
resolved SDK1.2.0 for the CLI and SDK1.4.0 for the server, so they could not verify
the current sibling SDK. Install lifecycle scripts are deliberately skipped;
build the packages explicitly in the order above. The CLI build removes stale
outputs and excludes test fixtures from its distributable files.

## Package state

| Package | Verified published version | Prepared source | Existing declaration |
| --- | --- | --- | --- |
| SDK |1.5.2|1.5.3, unreleased|Apache-2.0 in manifest/README/npm |
| CLI |1.3.0|1.3.1, unreleased|Apache-2.0 in README; corrected source manifest |
| Server |1.2.0|1.2.1, unreleased|MIT in manifest/npm |

No umbrella software version or license is asserted. The legacy website legal
documents separately declare CC BY4.0 documentation and Apache-2.0 website code.
No new npm release is made by these changes or by publishing documentation.

## Prepared hardening

The unreleased source checks signed JSON shape and finite clock/window bounds,
normalizes replay identity around the verified signer and signature, checks host
policy before one-time admission, and retains replay state through the validity
horizon. Optional JSON fields remain stable across wire transport, including
own prototype-named extension keys. New CLI identity files use private,
exclusive creation so existing files and symlink targets are preserved.

CCE server helpers require a trusted subject-key resolver by default. An explicit
`allowEmbeddedSubjectKey` option is available only for prototype policies.
Requests may narrow stored challenge constraints and server TTL/mode policy;
they cannot widen them. Signing happens before the atomic challenge claim, and
only the claim winner returns its signed capsule.

## Integration boundaries

The current clock uses milliseconds from `Date.now()`. TPS fields and profile
labels are optional metadata/type references; no native TPS calendar conversion
or authenticated TPS clock is implemented. Mode labels do not implement WebAuthn,
device attestation, biometric checks or parent-session validation.

Applications must bind proofs to their issued challenges, trusted keys, expected
actions and assurance policy. They must also enforce audiences, constraints,
expiry, session continuity and downstream business-effect consistency. Hashes
provide integrity relative to trusted identifiers. CCE issuer signatures need a
trusted issuer key; this claims path signs JSON and does not encrypt payloads.

The bounded in-memory stores are process-local examples. Use atomic persistent
stores for shared replay/lifecycle state. The legacy CCE-to-standard capsule
store adapter does not establish a complete CCE retrieval API. This workspace
does not start an authentication server or establish production readiness.
