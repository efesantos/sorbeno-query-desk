import type { ByokConfig, PrincipalContext, SchemaCatalog } from '../types.js';
import { getAllowedColumns } from '../governance/policy.js';

export class ByokError extends Error {
  public readonly code: string;
  public readonly statusCode: number;

  constructor(message: string, code = 'BYOK_ERROR', statusCode = 400) {
    super(message);
    this.name = 'ByokError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

export function loadByokConfigFromEnv(env: NodeJS.ProcessEnv = process.env): ByokConfig {
  const enabled = String(env.QUERY_DESK_BYOK_ENABLED ?? 'false').toLowerCase() === 'true';
  const endpoint = env.QUERY_DESK_BYOK_ENDPOINT?.trim() || null;
  const apiKey = env.QUERY_DESK_BYOK_API_KEY?.trim() || null;
  return {
    enabled,
    endpoint,
    apiKey,
    timeoutMs: 10000,
    maxResponseBytes: 32768,
  };
}

export function redactSecrets(text: string, config?: ByokConfig): string {
  let out = text;
  if (config?.apiKey && config.apiKey.length >= 4) {
    out = out.split(config.apiKey).join('[REDACTED_KEY]');
  }
  out = out.replace(/(postgres|postgresql|mysql):\/\/[^\s"'`]+/gi, '$1://[REDACTED_URI]');
  out = out.replace(/Bearer\s+[A-Za-z0-9._-]+/gi, 'Bearer [REDACTED]');
  return out;
}

export function validateByokEndpointUrl(endpoint: string): URL {
  let url: URL;
  try {
    url = new URL(endpoint);
  } catch {
    throw new ByokError('Invalid QUERY_DESK_BYOK_ENDPOINT URL.', 'INVALID_BYOK_ENDPOINT', 400);
  }
  const isHttps = url.protocol === 'https:';
  const isLoopbackStub =
    url.protocol === 'http:' && (url.hostname === '127.0.0.1' || url.hostname === 'localhost');
  if (!isHttps && !isLoopbackStub) {
    throw new ByokError(
      'BYOK endpoint must use https: (or http://127.0.0.1 for local testing).',
      'INSECURE_BYOK_ENDPOINT',
      400
    );
  }
  return url;
}

export async function translateWithByok(
  question: string,
  catalog: SchemaCatalog,
  principal: PrincipalContext,
  config: ByokConfig
): Promise<string> {
  if (!config.enabled) {
    throw new ByokError(
      'Optional BYOK provider is disabled by default. Set QUERY_DESK_BYOK_ENABLED=true, QUERY_DESK_BYOK_ENDPOINT, and QUERY_DESK_BYOK_API_KEY on the server to enable.',
      'BYOK_DISABLED',
      400
    );
  }
  if (!config.endpoint || !config.apiKey) {
    throw new ByokError(
      'BYOK is enabled but QUERY_DESK_BYOK_ENDPOINT or QUERY_DESK_BYOK_API_KEY is missing from server environment.',
      'BYOK_MISCONFIGURED',
      500
    );
  }

  const endpointUrl = validateByokEndpointUrl(config.endpoint);

  // Transmit ONLY role-filtered schema metadata (zero rows, zero denied columns)
  const roleFilteredSchema = catalog.tables.map((t) => ({
    table: t.name,
    columns: getAllowedColumns(t, principal),
    foreignKeys: t.foreignKeys,
  }));

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), config.timeoutMs);

  try {
    const res = await fetch(endpointUrl, {
      method: 'POST',
      redirect: 'error',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${config.apiKey}`,
      },
      body: JSON.stringify({
        question,
        dialect: catalog.dialect,
        schema: roleFilteredSchema,
      }),
      signal: controller.signal,
    });

    if (!res.ok) {
      throw new ByokError(
        `BYOK provider responded with HTTP ${res.status}.`,
        'BYOK_UPSTREAM_ERROR',
        502
      );
    }

    // Stream response with incremental byte limit to prevent unbounded memory buffering
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;
    if (res.body) {
      const reader = res.body.getReader();
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value) {
            totalBytes += value.byteLength;
            if (totalBytes > config.maxResponseBytes) {
              await reader.cancel();
              throw new ByokError(
                'BYOK provider response exceeded maximum size limit.',
                'BYOK_RESPONSE_TOO_LARGE',
                502
              );
            }
            chunks.push(value);
          }
        }
      } finally {
        reader.releaseLock();
      }
    }
    const rawText = Buffer.concat(chunks).toString('utf8');

    const parsed = JSON.parse(rawText) as { sql?: unknown };
    if (typeof parsed.sql !== 'string' || parsed.sql.trim().length === 0) {
      throw new ByokError('BYOK provider did not return a non-empty "sql" field.', 'BYOK_INVALID_RESPONSE', 502);
    }
    return parsed.sql.trim();
  } catch (err) {
    if (err instanceof ByokError) {
      throw new ByokError(redactSecrets(err.message, config), err.code, err.statusCode);
    }
    const msg = err instanceof Error ? err.message : String(err);
    throw new ByokError(`BYOK request failed: ${redactSecrets(msg, config)}`, 'BYOK_REQUEST_FAILED', 502);
  } finally {
    clearTimeout(timer);
  }
}
