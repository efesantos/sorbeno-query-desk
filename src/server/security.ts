import type { IncomingMessage, ServerResponse } from 'node:http';
import { redactSecrets } from '../analyst/byok.js';

export const STRICT_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'";

const LOOPBACK_HOSTS = new Set(['127.0.0.1', '::1', 'localhost']);

export class SecurityError extends Error {
  public readonly statusCode: number;
  public readonly code: string;

  constructor(message: string, statusCode = 403, code = 'SECURITY_REJECTED') {
    super(message);
    this.name = 'SecurityError';
    this.statusCode = statusCode;
    this.code = code;
  }
}

export function assertLoopbackHost(
  host: string,
  env: NodeJS.ProcessEnv = process.env
): string {
  const normalized = host.trim().toLowerCase();
  if (LOOPBACK_HOSTS.has(normalized)) {
    return normalized;
  }
  const allowContainerBind =
    String(env.QUERY_DESK_ALLOW_CONTAINER_BIND ?? 'false').toLowerCase() === 'true';
  if (allowContainerBind && (normalized === '0.0.0.0' || normalized === '::')) {
    return normalized;
  }
  throw new SecurityError(
    `Refusing to bind non-loopback host "${host}". Sorbeno Query Desk binds strictly to 127.0.0.1, ::1, or localhost by default (set QUERY_DESK_ALLOW_CONTAINER_BIND=true only inside a loopback-published Docker container).`,
    500,
    'NON_LOOPBACK_BIND_REJECTED'
  );
}

export function isValidHostHeader(hostHeader: string | undefined, boundPort: number): boolean {
  if (!hostHeader) return false;
  const trimmed = hostHeader.trim().toLowerCase();
  const allowed = new Set([
    `127.0.0.1:${boundPort}`,
    `localhost:${boundPort}`,
    `[::1]:${boundPort}`,
  ]);
  if (boundPort === 80) {
    allowed.add('127.0.0.1');
    allowed.add('localhost');
    allowed.add('[::1]');
  }
  return allowed.has(trimmed);
}

export function validateMutatingRequest(req: IncomingMessage, boundPort: number): void {
  const contentType = String(req.headers['content-type'] ?? '').toLowerCase();
  if (!contentType.startsWith('application/json')) {
    throw new SecurityError(
      'Mutating requests must use Content-Type: application/json.',
      415,
      'UNSUPPORTED_MEDIA_TYPE'
    );
  }

  const secFetchSite = req.headers['sec-fetch-site'];
  if (typeof secFetchSite === 'string') {
    const val = secFetchSite.trim().toLowerCase();
    if (val !== 'same-origin' && val !== 'none') {
      throw new SecurityError(
        `Cross-site request blocked (Sec-Fetch-Site: ${secFetchSite}).`,
        403,
        'CROSS_SITE_BLOCKED'
      );
    }
  }

  const origin = req.headers.origin;
  if (typeof origin === 'string') {
    const trimmed = origin.trim().toLowerCase();
    if (trimmed === 'null' || trimmed === '') {
      throw new SecurityError('Requests with Origin: null are rejected.', 403, 'NULL_ORIGIN_BLOCKED');
    }
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      throw new SecurityError('Malformed Origin header rejected.', 403, 'INVALID_ORIGIN');
    }
    const validPort = parsed.port === '' ? (parsed.protocol === 'https:' ? '443' : '80') : parsed.port;
    const isLoopbackOrigin =
      parsed.protocol === 'http:' &&
      (parsed.hostname === '127.0.0.1' ||
        parsed.hostname === 'localhost' ||
        parsed.hostname === '[::1]' ||
        parsed.hostname === '::1') &&
      validPort === String(boundPort);

    if (!isLoopbackOrigin) {
      throw new SecurityError(
        `Cross-origin request from "${origin}" rejected by same-origin policy.`,
        403,
        'CROSS_ORIGIN_BLOCKED'
      );
    }
  }
}

export function applySecurityHeaders(res: ServerResponse): void {
  res.setHeader('Content-Security-Policy', STRICT_CSP);
  res.setHeader('X-Robots-Tag', 'noindex, nofollow');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store');
}

export async function readJsonBody(
  req: IncomingMessage,
  maxBytes = 65536
): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBytes) {
      throw new SecurityError(`Request payload exceeded limit (${maxBytes} bytes).`, 413, 'PAYLOAD_TOO_LARGE');
    }
    chunks.push(buf);
  }
  const raw = Buffer.concat(chunks).toString('utf8').trim();
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new SecurityError('Request JSON body must be an object.', 400, 'INVALID_JSON_OBJECT');
    }
    return parsed as Record<string, unknown>;
  } catch (err) {
    if (err instanceof SecurityError) throw err;
    throw new SecurityError('Malformed JSON request body.', 400, 'INVALID_JSON');
  }
}

export function sanitizeErrorMessage(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  return redactSecrets(raw);
}
