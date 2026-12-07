import { fileURLToPath } from 'node:url';
import express from 'express';
import { runSdkDemo, demoScenario, sdkVersion } from './src/demo.js';
import { assertEvidenceReady, profile, verifyPinnedEvidence } from './src/evidence.js';
import manifest from './package.json' with { type: 'json' };

const app = express();
const service = 'qubi-public-evidence';
const docs = fileURLToPath(new URL('./public/docs.html', import.meta.url));
const capabilities = {
  sdkDemo: 'live',
  signedRecords: 'live',
  publicPreprocessing: 'live',
  literalReceiptBinding: 'pinned',
  starkVerification: 'archived-native-replay',
  uploads: false,
};

app.disable('x-powered-by');
app.set('query parser', 'simple');
app.use('/api', (_req, response, next) => {
  response.set({
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  });
  next();
});

function error(response, status, code, message) {
  response.status(status).json({ status: 'error', error: { code, message } });
}

function requireJson(request, response, next) {
  if (Object.keys(request.query).length) {
    return error(response, 400, 'unexpected_query', 'Supply fixture selection in the JSON body.');
  }
  const type = request.get('content-type')?.split(';')[0].trim().toLowerCase();
  if (type !== 'application/json') {
    return error(response, 415, 'unsupported_content_type', 'Use application/json with the documented fixture fields.');
  }
  return next();
}

function hasFields(body, names) {
  return body && typeof body === 'object' && !Array.isArray(body)
    && Object.keys(body).length === names.length && names.every((name) => Object.hasOwn(body, name));
}

const json = express.json({ limit: 1024, inflate: false });

app.get('/api/health', (_request, response) => {
  response.json({ status: 'ok', service, version: manifest.version });
});

app.get('/api/status', (_request, response, next) => {
  try {
    assertEvidenceReady();
    response.json({ service, version: manifest.version, sdkVersion, profile, capabilities, status: 'ready' });
  } catch {
    next(new Error('Pinned evidence readiness check failed'));
  }
});

app.options(['/api/demo', '/api/verify'], (_request, response) => response.sendStatus(204));

app.post('/api/demo', requireJson, json, (request, response) => {
  if (!hasFields(request.body, ['scenario']) || request.body.scenario !== demoScenario) {
    return error(response, 400, 'invalid_scenario', 'Select the seal-audit-recover synthetic scenario.');
  }
  return response.json(runSdkDemo());
});

app.post('/api/verify', requireJson, json, (request, response) => {
  const body = request.body;
  if (!hasFields(body, ['delivery', 'receipt'])
    || !['primary', 'alternate'].includes(body.delivery)
    || !['generic', 'grouped'].includes(body.receipt)) {
    return error(response, 400, 'invalid_selection', 'Select a built-in delivery and receipt.');
  }
  return response.json(verifyPinnedEvidence(body.delivery, body.receipt));
});

app.get(['/', '/docs'], (_request, response) => response.redirect('/docs.html'));
app.get('/docs.html', (_request, response) => response.sendFile(docs));

app.use('/api', (_request, response) => error(response, 404, 'not_found', 'Unknown API route.'));
app.use((failure, _request, response, next) => {
  if (response.headersSent) return next(failure);
  if (failure.type === 'entity.too.large') return error(response, 413, 'body_too_large', 'The fixture request limit is 1024 bytes.');
  if (failure.status === 415) return error(response, 415, 'unsupported_body_encoding', 'Use uncompressed UTF-8 JSON.');
  if (failure.status === 400) return error(response, 400, 'invalid_json', 'Send a valid JSON object.');
  return error(response, 503, 'evidence_unavailable', 'The local SDK or pinned evidence check could not complete.');
});

export default app;
