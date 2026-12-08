import * as fs from 'fs';
import * as path from 'path';

/**
 * Ensure a directory exists, creating it if necessary.
 */
export function ensureDir(filePath: string): void {
  const dir = path.dirname(filePath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
}

/**
 * Write an object as JSON to a file.
 */
export function writeJsonFile(filePath: string, data: unknown): void {
  ensureDir(filePath);
  fs.writeFileSync(filePath, JSON.stringify(data, null, 2) + '\n');
}

/** New identity keys are private and never replace an existing identity/symlink. */
export function writeSecretJsonFile(filePath: string, data: unknown): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  const descriptor = fs.openSync(filePath, 'wx', 0o600);
  try { fs.writeFileSync(descriptor, JSON.stringify(data, null, 2) + '\n'); }
  finally { fs.closeSync(descriptor); }
}

/**
 * Read a JSON file and parse it.
 */
export function readJsonFile<T>(filePath: string): T {
  const content = fs.readFileSync(filePath, 'utf-8');
  return JSON.parse(content) as T;
}
