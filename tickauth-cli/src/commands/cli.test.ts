import { afterEach, expect, it } from 'vitest';
import { mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { spawnSync } from 'node:child_process';
import { writeSecretJsonFile } from './fsutil';
const temporary: string[] = [];
const temp = () => { const p = mkdtempSync(join(tmpdir(), 'tickauth-cli-test-')); temporary.push(p); return p; };
afterEach(() => temporary.splice(0).forEach(p => rmSync(p, { recursive: true, force: true })));
const cli = resolve('tickauth-cli/dist/index.js');
function run(args: string[], cwd: string) { return spawnSync(process.execPath, [cli, ...args], { cwd, encoding: 'utf8', timeout: 10_000 }); }
it('creates new private identity files exclusively with private new parent directories', () => {
  const root = temp(), path = join(root, 'private', 'identity.json'); writeSecretJsonFile(path, { privateKeyHex: 'fixture-only' });
  expect(statSync(path).mode & 0o777).toBe(0o600); expect(statSync(join(root, 'private')).mode & 0o777).toBe(0o700);
  expect(() => writeSecretJsonFile(path, { privateKeyHex: 'replacement' })).toThrow(); expect(JSON.parse(readFileSync(path, 'utf8')).privateKeyHex).toBe('fixture-only');
});
it('does not follow an existing identity symlink or replace its target', () => {
  const root = temp(), target = join(root, 'target'), link = join(root, 'identity'); writeFileSync(target, 'keep'); symlinkSync(target, link);
  expect(() => writeSecretJsonFile(link, {})).toThrow(); expect(readFileSync(target, 'utf8')).toBe('keep');
});
it('runs the compiled CLI end-to-end against the patched local SDK, never a provider', () => {
  const cwd = temp(); expect(run(['--version'], cwd)).toMatchObject({ status: 0, stdout: '1.3.1\n' });
  expect(run(['init'], cwd).status).toBe(0); const id = join(cwd, '.tickauth/identity.json'); const original = readFileSync(id, 'utf8');
  expect(statSync(id).mode & 0o777).toBe(0o600); expect(run(['init'], cwd).status).not.toBe(0); expect(readFileSync(id,'utf8')).toBe(original);
  expect(run(['challenge','-a','documents.read','-m','AGENT','-o','challenge.json'], cwd).status).toBe(0);
  expect(run(['sign','-c','challenge.json','-i',id,'-o','proof.json'], cwd).status).toBe(0);
  const key = JSON.parse(original).publicKeyHex;
  expect(run(['verify','-p','proof.json','--pubkey',key], cwd).status).toBe(0);
  expect(run(['verify','-p','proof.json'], cwd).status).not.toBe(0);
});
