import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { version as installedSdkVersion } from '@qubi-protocol/sdk';
import app from '../app.js';
import manifest from '../package.json' with { type: 'json' };
import lockfile from '../package-lock.json' with { type: 'json' };

const expectedSdkVersion = '0.1.2';
let origin;
let server;

before(async () => {
  server = app.listen(0, '127.0.0.1');
  await new Promise((resolve, reject) => server.once('listening', resolve).once('error', reject));
  origin = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  if (server?.listening) await new Promise((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
});

function post(route, body, options = {}) {
  return fetch(origin + route, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...options.headers },
    body: typeof body === 'string' ? body : JSON.stringify(body),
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
  const status = await result.json();
  assert.equal(status.status, 'ready');
  assert.equal(status.sdkVersion, expectedSdkVersion);
  assert.equal(status.profile.id, 'v14');
  assert.equal(status.capabilities.sdkDemo, 'live');
  assert.equal(status.capabilities.starkVerification, 'archived-native-replay');
  assert.equal(status.capabilities.uploads, false);
  const docs = await fetch(origin + '/docs');
  assert.equal(docs.status, 200);
  assert.match(await docs.text(), /\/api\/demo/);
});

test('runs the real SDK and detects a tampered payload despite a valid updated batch digest', async () => {
  const result = await post('/api/demo', { scenario: 'seal-audit-recover' });
  assert.equal(result.status, 200);
  const demo = await result.json();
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
      const verified = await result.json();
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
  assert.equal((await post('/api/demo', 'multipart test', { headers: { 'content-type': 'multipart/form-data; boundary=fixture' } })).status, 415);
  assert.equal((await post('/api/demo?field=extra', { scenario: 'seal-audit-recover' })).status, 400);
  const preflight = await fetch(origin + '/api/verify', { method: 'OPTIONS' });
  assert.equal(preflight.status, 204);
});
