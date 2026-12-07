import manifest from '../../../package.json' with { type: 'json' };
import { demoScenario, runSdkDemo, sdkVersion } from '../../../src/demo.ts';
import { assertEvidenceReady, profile, verifyPinnedEvidence } from '../../../src/evidence.ts';
import { apiError, apiFailure, apiJson, apiPreflight, hasFields, readFixtureJson } from '../../../src/http.ts';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const service = 'qubi-public-evidence';
const capabilities = {
  sdkDemo: 'live',
  signedRecords: 'live',
  publicPreprocessing: 'live',
  literalReceiptBinding: 'pinned',
  starkVerification: 'archived-native-replay',
  uploads: false,
};

async function handle(request: Request) {
  const path = new URL(request.url).pathname;
  const method = request.method;
  try {
    if (method === 'GET' || method === 'HEAD') {
      if (path === '/api/health') return apiJson({ status: 'ok', service, version: manifest.version });
      if (path === '/api/status') {
        assertEvidenceReady();
        return apiJson({ service, version: manifest.version, sdkVersion, profile, capabilities, status: 'ready' });
      }
    }

    if (path === '/api/demo' || path === '/api/verify') {
      if (method === 'OPTIONS') return apiPreflight();
      if (method === 'POST') {
        const body = await readFixtureJson(request);
        if (path === '/api/demo') {
          if (!hasFields(body, ['scenario']) || body.scenario !== demoScenario) {
            return apiError(400, 'invalid_scenario', 'Select the seal-audit-recover synthetic scenario.');
          }
          return apiJson(runSdkDemo());
        }

        if (!hasFields(body, ['delivery', 'receipt'])
          || (body.delivery !== 'primary' && body.delivery !== 'alternate')
          || (body.receipt !== 'generic' && body.receipt !== 'grouped')) {
          return apiError(400, 'invalid_selection', 'Select a built-in delivery and receipt.');
        }
        return apiJson(verifyPinnedEvidence(body.delivery, body.receipt));
      }
    }
    return apiError(404, 'not_found', 'Unknown API route.');
  } catch (error) {
    return apiFailure(error);
  }
}

export { handle as GET, handle as HEAD, handle as POST, handle as OPTIONS, handle as PUT, handle as PATCH, handle as DELETE };
