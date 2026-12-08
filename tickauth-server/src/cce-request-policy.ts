import type { CceCapsuleConstraints, CceChallenge } from '@nextera.one/tickauth-sdk';

const record = (value: unknown): value is Record<string, unknown> => value !== null && typeof value === 'object' && !Array.isArray(value);
const list = (value: unknown): value is string[] => Array.isArray(value) && value.every(item => typeof item === 'string' && item.trim().length > 0);

/** HTTP request fields can narrow an issued challenge, never widen its authority. */
export function cceRequestPolicy(input: Record<string, unknown>, challenge: CceChallenge,
  maxTtl: number, defaultMode: 'SINGLE_USE' | 'SESSION') {
  const ttl = input.ttlSeconds ?? maxTtl;
  if (!Number.isSafeInteger(ttl) || (ttl as number) <= 0 || (ttl as number) > maxTtl) throw new Error('ttlSeconds exceeds server policy');
  const mode = input.mode ?? defaultMode;
  if (mode !== 'SINGLE_USE' && mode !== 'SESSION' || mode === 'SESSION' && defaultMode !== 'SESSION') throw new Error('mode exceeds server policy');
  let scope = challenge.cce_scope;
  if (input.scope !== undefined) {
    if (!list(input.scope) || !input.scope.every(item => (challenge.cce_scope ?? []).includes(item))) throw new Error('scope exceeds signed challenge');
    scope = input.scope;
  }
  if (input.policyHash !== undefined && input.policyHash !== challenge.cce_policy_hash) throw new Error('policyHash differs from signed challenge');
  let constraints = challenge.cce_constraints;
  if (input.constraints !== undefined) {
    if (!record(input.constraints)) throw new Error('constraints must be an object');
    const proposed = input.constraints;
    if (Object.keys(proposed).some(key => !['max_payload_bytes','ip_allow','device_allow','country_allow'].includes(key))) throw new Error('unknown constraint');
    constraints = { ...challenge.cce_constraints };
    if (proposed.max_payload_bytes !== undefined) {
      const value = proposed.max_payload_bytes;
      if (!Number.isSafeInteger(value) || (value as number) <= 0
        || (value as number) > (challenge.cce_constraints?.max_payload_bytes ?? Number.MAX_SAFE_INTEGER)) throw new Error('payload bound exceeds signed challenge');
      constraints.max_payload_bytes = value as number;
    }
    for (const key of ['ip_allow','device_allow','country_allow'] as const) {
      if (proposed[key] === undefined) continue;
      const value = proposed[key];
      const bound = challenge.cce_constraints?.[key];
      if (!list(value) || value.length === 0 || bound && !value.every(item => bound.includes(item))) throw new Error('allowlist exceeds signed challenge');
      constraints[key] = value;
    }
  }
  return { ttlSeconds: ttl as number, mode: mode as 'SINGLE_USE' | 'SESSION', scope, constraints: constraints as CceCapsuleConstraints | undefined, policyHash: challenge.cce_policy_hash };
}
