import assert from 'node:assert/strict';
import { spawn, type ChildProcess } from 'node:child_process';
import { once } from 'node:events';
import { readFile } from 'node:fs/promises';
import { request } from 'node:http';
import { after, before, test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { gzipSync } from 'node:zlib';
import { version as installedSdkVersion } from '@qubi-protocol/sdk';
import type { runSdkDemo } from '../src/demo.ts';
import type { verifyPinnedEvidence } from '../src/evidence.ts';
import manifest from '../package.json' with { type: 'json' };
import lockfile from '../package-lock.json' with { type: 'json' };

const expectedSdkVersion = '0.1.2';
let origin: string;
let server: ChildProcess | undefined;
let logs = '';

before(async () => {
  const child = spawn(process.execPath, [
    'node_modules/next/dist/bin/next', 'start', '--hostname', '127.0.0.1', '--port', '0',
  ], { env: { ...process.env, NEXT_TELEMETRY_DISABLED: '1' }, stdio: ['ignore', 'pipe', 'pipe'] });
  server = child;
  child.stdout.on('data', (chunk: Buffer) => { logs += chunk.toString(); });
  child.stderr.on('data', (chunk: Buffer) => { logs += chunk.toString(); });
  const deadline = Date.now() + 15_000;
  while (Date.now() < deadline && child.exitCode === null) {
    const port = /http:\/\/127\.0\.0\.1:(\d+)/.exec(logs)?.[1];
    if (port && port !== '0') {
      origin = `http://127.0.0.1:${port}`;
      const ready = await fetch(origin + '/api/health', { signal: AbortSignal.timeout(500) })
        .then((response) => response.ok, () => false);
      if (ready) return;
    }
    await delay(50);
  }
  assert.fail(`Next.js production server did not become ready:\n${logs}`);
});

after(async () => {
  if (server && server.exitCode === null && server.signalCode === null) {
    const exited = once(server, 'exit');
    server.kill('SIGTERM');
    await exited;
  }
});

function post(route: string, body: unknown, headers: Record<string, string> = {}) {
  return fetch(origin + route, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...headers },
    body: typeof body === 'string'
      ? body
      : JSON.stringify(body),
  });
}

test('pins and imports the SDK release from the public npm registry', () => {
  const sdk = lockfile.packages['node_modules/@qubi-protocol/sdk'];
  assert.equal(manifest.dependencies['@qubi-protocol/sdk'], expectedSdkVersion);
  assert.equal(sdk.version, expectedSdkVersion);
  assert.equal(sdk.resolved, `https://registry.npmjs.org/@qubi-protocol/sdk/-/sdk-${expectedSdkVersion}.tgz`);
  assert.match(sdk.integrity, /^sha512-[A-Za-z0-9+/]+={0,2}$/);
  assert.equal(installedSdkVersion, expectedSdkVersion);
});

test('reports the exact evidence profile and serves documentation', async () => {
  const health = await (await fetch(origin + '/api/health')).json();
  assert.equal(health.status, 'ok');
  const result = await fetch(origin + '/api/status');
  assert.equal(result.status, 200);
  assert.equal(result.headers.get('access-control-allow-origin'), '*');
  assert.equal(result.headers.get('access-control-allow-credentials'), null);
  const status = await result.json() as {
    status: string; sdkVersion: string; profile: { id: string };
    capabilities: { sdkDemo: string; starkVerification: string; uploads: boolean };
  };
  assert.equal(status.status, 'ready');
  assert.equal(status.sdkVersion, expectedSdkVersion);
  assert.equal(status.profile.id, 'v14');
  assert.equal(status.capabilities.sdkDemo, 'live');
  assert.equal(status.capabilities.starkVerification, 'archived-native-replay');
  assert.equal(status.capabilities.uploads, false);
  const redirect = await fetch(origin + '/docs', { redirect: 'manual' });
  assert.equal(redirect.status, 302);
  assert.equal(redirect.headers.get('location'), '/docs.html');
  const docs = await fetch(origin + '/docs');
  assert.equal(docs.status, 200);
  assert.match(await docs.text(), /\/api\/demo/);
});

test('runs the real SDK and detects a tampered payload despite a valid updated batch digest', async () => {
  const result = await post('/api/demo', { scenario: 'seal-audit-recover' });
  assert.equal(result.status, 200);
  const demo = await result.json() as ReturnType<typeof runSdkDemo>;
  assert.equal(demo.status, 'complete');
  assert.equal(demo.evidence.sdkVersion, expectedSdkVersion);
  assert.ok(demo.checks.every((check) => check.status === 'pass' && check.mode === 'live'));
  assert.equal(demo.evidence.itemCount, 2);
  assert.equal(demo.evidence.verifiedOpens, 3);
  assert.equal(demo.evidence.exactRecovery, true);
  assert.equal(demo.evidence.tamperedDeliveryRejected, true);
  assert.equal(demo.evidence.auditMode, 'local-private-witness');
  assert.ok(demo.evidence.deliveryBytes > 0);
  assert.ok(demo.durationMs > 0);
});

test('authenticates each fixture, checks both receipt pins and separates archived replay from live checks', async () => {
  for (const receipt of ['generic', 'grouped']) {
    for (const delivery of ['primary', 'alternate']) {
      const result = await post('/api/verify', { receipt, delivery });
      assert.equal(result.status, 200);
      const verified = await result.json() as ReturnType<typeof verifyPinnedEvidence>;
      const isMatch = delivery === 'primary';
      assert.equal(verified.status, isMatch ? 'match' : 'mismatch');
      assert.equal(verified.evidence.archivedNativeReplay, isMatch);
      assert.equal(verified.evidence.deliveryJournalSha256 === verified.evidence.receiptJournalSha256, isMatch);
      assert.equal(verified.checks.filter((check) => check.mode === 'live').length, 3);
      assert.ok(verified.checks.some((check) => check.mode === 'archived' && check.status === 'recorded'));
    }
  }
});

test('rejects private fields, upload content, invalid identifiers, oversized bodies, and malformed JSON', async () => {
  const wrong = await post('/api/demo', { scenario: 'seal-audit-recover', privateKey: 'synthetic-rejection-marker' });
  assert.equal(wrong.status, 400);
  assert.doesNotMatch(await wrong.text(), /synthetic-rejection-marker/);
  assert.equal((await post('/api/verify', { receipt: 'arbitrary', delivery: 'primary' })).status, 400);
  assert.equal((await post('/api/verify', '{')).status, 400);
  assert.equal((await post('/api/demo', { scenario: 'x'.repeat(4096) })).status, 413);
  assert.equal((await post('/api/demo', 'multipart test', { 'Content-Type': 'multipart/form-data; boundary=fixture' })).status, 415);
  assert.equal((await post('/api/demo?field=extra', { scenario: 'seal-audit-recover' })).status, 400);
  const preflight = await fetch(origin + '/api/verify', { method: 'OPTIONS' });
  assert.equal(preflight.status, 204);
});

test('preserves API error and preflight responses in the production server', async () => {
  for (const route of ['/api', '/api/unknown/child', '/api/demo']) {
    const response = await fetch(origin + route);
    assert.equal(response.status, 404);
    assert.equal(response.headers.get('access-control-allow-origin'), '*');
    assert.equal(response.headers.get('cache-control'), 'no-store');
    assert.deepEqual(await response.json(), {
      status: 'error', error: { code: 'not_found', message: 'Unknown API route.' },
    });
  }
  const response = await fetch(origin + '/api/demo', { method: 'OPTIONS' });
  assert.equal(response.status, 204);
  assert.equal(response.headers.get('access-control-allow-methods'), 'GET, POST, OPTIONS');
  assert.equal(response.headers.get('access-control-allow-headers'), 'Content-Type');
  assert.equal(await response.text(), '');
  const head = await fetch(origin + '/api/status', { method: 'HEAD' });
  assert.equal(head.status, 200);
  assert.equal(await head.text(), '');
});

test('rejects compressed, chunked over-limit, and invalid UTF-8 bodies', async () => {
  const compressed = await fetch(origin + '/api/demo', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Content-Encoding': 'gzip' },
    body: gzipSync('{"scenario":"seal-audit-recover"}'),
  });
  assert.equal(compressed.status, 415);
  assert.deepEqual(await compressed.json(), {
    status: 'error', error: { code: 'unsupported_body_encoding', message: 'Use uncompressed UTF-8 JSON.' },
  });
  const invalid = await fetch(origin + '/api/demo', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: new Uint8Array([0xc3, 0x28]),
  });
  assert.equal(invalid.status, 400);
  const chunked = await new Promise<{ status: number | undefined; body: string }>((resolve, reject) => {
    const stream = request(origin + '/api/demo', { method: 'POST', headers: { 'Content-Type': 'application/json' } },
      (response) => {
        let body = '';
        response.setEncoding('utf8');
        response.on('data', (chunk: string) => { body += chunk; });
        response.once('end', () => resolve({ status: response.statusCode, body }));
        response.once('error', reject);
      });
    stream.once('error', reject);
    stream.setTimeout(5000, () => stream.destroy(new Error('Timed out waiting for API response')));
    stream.write('a'.repeat(1024));
    stream.end('b');
  });
  assert.equal(chunked.status, 413);
  assert.equal(JSON.parse(chunked.body).error.code, 'body_too_large');
});

test('includes exact public artifacts and the registry SDK in the Next.js function trace', async () => {
  const path = '.next/server/app/api/[[...path]]/route.js.nft.json';
  const trace = JSON.parse(await readFile(path, 'utf8')) as { files: string[] };
  for (const filename of ['public.json', 'generic-receipt.json', 'grouped-receipt.json']) {
    assert.ok(trace.files.some((file) => file.endsWith('/evidence/' + filename)), filename);
  }
  assert.ok(trace.files.some((file) => file.endsWith('/node_modules/@qubi-protocol/sdk/sdk/index.mjs')));
  assert.ok(trace.files.every((file) => !file.endsWith('/test/api.test.ts')));
});
