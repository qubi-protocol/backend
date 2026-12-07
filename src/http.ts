const maxBodyBytes = 1024;
const apiHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
};

export function apiJson(result: unknown, status = 200) {
  return Response.json(result, { status, headers: apiHeaders });
}

export function apiError(status: number, code: string, message: string) {
  return apiJson({ status: 'error', error: { code, message } }, status);
}

export function apiPreflight() {
  return new Response(null, { status: 204, headers: apiHeaders });
}

export function docsRedirect() {
  return new Response(null, { status: 302, headers: { Location: '/docs.html' } });
}

class RequestError extends Error {
  status: number;
  code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

function tooLarge() {
  return new RequestError(413, 'body_too_large', 'The fixture request limit is 1024 bytes.');
}

function invalidJson() {
  return new RequestError(400, 'invalid_json', 'Send a valid JSON object.');
}

export async function readFixtureJson(request: Request): Promise<unknown> {
  if (new URL(request.url).search) {
    throw new RequestError(400, 'unexpected_query', 'Supply fixture selection in the JSON body.');
  }
  const contentType = request.headers.get('content-type')?.split(';');
  if (contentType?.[0].trim().toLowerCase() !== 'application/json') {
    throw new RequestError(415, 'unsupported_content_type', 'Use application/json with the documented fixture fields.');
  }
  const encoding = request.headers.get('content-encoding')?.trim().toLowerCase();
  const charset = contentType
    .slice(1)
    .map((part) => /^charset\s*=\s*"?([^"]+)"?$/i.exec(part.trim())?.[1].toLowerCase())
    .find((value) => value !== undefined);
  if ((encoding && encoding !== 'identity') || (charset && charset !== 'utf-8')) {
    throw new RequestError(415, 'unsupported_body_encoding', 'Use uncompressed UTF-8 JSON.');
  }
  if (Number(request.headers.get('content-length')) > maxBodyBytes) throw tooLarge();
  if (!request.body) throw invalidJson();

  const reader = request.body.getReader();
  const bytes = new Uint8Array(maxBodyBytes);
  let length = 0;
  try {
    for (;;) {
      const part = await reader.read();
      if (part.done) break;
      if (length + part.value.byteLength > maxBodyBytes) {
        void reader.cancel().catch(() => {});
        throw tooLarge();
      }
      bytes.set(part.value, length);
      length += part.value.byteLength;
    }
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes.subarray(0, length));
    return JSON.parse(text) as unknown;
  } catch (error) {
    if (error instanceof RequestError) throw error;
    throw invalidJson();
  } finally {
    reader.releaseLock();
  }
}

export function hasFields<Names extends string>(
  value: unknown,
  names: readonly Names[],
): value is Record<Names, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value)
    && Object.keys(value).length === names.length && names.every((name) => Object.hasOwn(value, name));
}

export function apiFailure(error: unknown) {
  if (error instanceof RequestError) return apiError(error.status, error.code, error.message);
  return apiError(503, 'evidence_unavailable', 'The local SDK or pinned evidence check could not complete.');
}
