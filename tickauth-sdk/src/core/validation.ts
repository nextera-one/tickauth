/** Runtime checks at the signed JSON boundary. No custom objects or coercion. */
import type { TickAuthChallenge, TickAuthProof } from './types';

const modes = new Set(['PASSKEY', 'ATTESTED', 'PRESENCE', 'OFFLINE', 'AGENT']);
export const isRecord = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
  && [null, Object.prototype].includes(Object.getPrototypeOf(value));
export const isText = (value: unknown): value is string => typeof value === 'string' && value.trim().length > 0;
export const isTick = (value: unknown): value is number => Number.isSafeInteger(value) && (value as number) >= 0;
export const isKey = (value: unknown): value is string => typeof value === 'string' && /^[0-9a-f]{64}$/i.test(value);
export const isSignature = (value: unknown): value is string => typeof value === 'string' && /^[0-9a-f]{128}$/i.test(value);
export const isDateTick = (value: unknown): value is number => isTick(value) && value <= 8_640_000_000_000_000;

function jsonValue(value: unknown, seen = new Set<object>(), depth = 0, budget = { left: 10_000 }): boolean {
  if (--budget.left < 0 || depth > 32) return false;
  if (value === null || typeof value === 'string' || typeof value === 'boolean') return true;
  if (typeof value === 'number') return Number.isFinite(value);
  if (!Array.isArray(value) && !isRecord(value)) return false;
  if (seen.has(value)) return false;
  seen.add(value);
  const valid = Object.values(value).every(item => jsonValue(item, seen, depth + 1, budget));
  seen.delete(value);
  return valid;
}

export function validChallenge(value: unknown): value is TickAuthChallenge {
  try {
    if (!isRecord(value) || !jsonValue(value) || value.v !== 1 || !isText(value.id)
      || !isText(value.action) || !modes.has(String(value.mode)) || !isText(value.nonce)
      || !/^(?:[0-9a-f]{2})+$/i.test(value.nonce) || !isText(value.iat)
      || !Number.isFinite(Date.parse(value.iat)) || !isRecord(value.window)) return false;
    const window = value.window;
    if (!isTick(window.tickStart) || !isTick(window.tickEnd) || window.tickStart > window.tickEnd) return false;
    const drift = window.maxDriftMs ?? 1000;
    if (!isTick(drift) || !Number.isSafeInteger(window.tickEnd + drift)) return false;
    if (value.tickIndex !== undefined && !isTick(value.tickIndex)) return false;
    if (value.ctx !== undefined && !isRecord(value.ctx)) return false;
    for (const key of ['rp', 'sub', 'tickTps', 'tickProfile']) {
      if (value[key] !== undefined && !isText(value[key])) return false;
    }
    if (value.subject_public_key_hex !== undefined && !isKey(value.subject_public_key_hex)) return false;
    if (value.driftPolicy !== undefined && (!isRecord(value.driftPolicy)
      || !isTick(value.driftPolicy.past) || !isTick(value.driftPolicy.future))) return false;
    return true;
  } catch { return false; }
}

export function validProof(value: unknown): value is TickAuthProof {
  try {
    return isRecord(value) && value.v === 1 && validChallenge(value.challenge)
      && isDateTick(value.tick) && isText(value.signedAt) && Date.parse(value.signedAt) === value.tick
      && isRecord(value.sig) && value.sig.alg === 'ed25519' && isKey(value.sig.publicKeyHex)
      && isSignature(value.sig.sigHex) && (value.sig.kid === undefined || isText(value.sig.kid));
  } catch { return false; }
}
