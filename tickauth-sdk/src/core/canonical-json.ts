/** Sorted-key JSON, preserving ordinary JSON wire semantics for optional fields. */
export function canonicalJson(value: unknown): string {
  const seen = new Set<object>();
  function render(value: unknown, depth: number): string {
    if (depth > 32) throw new Error('Canonical JSON nesting exceeds supported depth');
    if (value !== null && typeof value === 'object') {
      if (seen.has(value)) throw new Error('Canonical JSON cannot contain cycles');
      seen.add(value);
      const result = Array.isArray(value)
        ? '[' + Array.from(value, item => item === undefined ? 'null' : render(item, depth + 1)).join(',') + ']'
        : '{' + Object.keys(value).filter(key => (value as Record<string, unknown>)[key] !== undefined).sort()
          .map(key => JSON.stringify(key) + ':' + render((value as Record<string, unknown>)[key], depth + 1)).join(',') + '}';
      seen.delete(value); return result;
    }
    if (typeof value === 'number' && !Number.isFinite(value)) throw new Error('Canonical JSON numbers must be finite');
    const encoded = JSON.stringify(value);
    if (encoded === undefined) throw new Error('Unsupported canonical JSON value');
    return encoded;
  }
  return render(value, 0);
}
