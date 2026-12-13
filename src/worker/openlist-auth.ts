import { sha256Hex } from './auth';
import {
  bytesToBase64Url,
  decodeUtf8Base64Url,
  encodeUtf8Base64Url,
  isRecord,
  timingSafeEqualStrings,
} from './shared/encoding';
import { deriveSessionHmacKey } from './shared/keys';
import type { Env } from './types';

const TOKEN_PREFIX = 'ol1';
const DEFAULT_TTL_SECONDS = 60 * 60 * 24 * 7;
const DEFAULT_DOWNLOAD_SIGN_TTL_SECONDS = 900;
const encoder = new TextEncoder();

interface OpenListTokenPayload {
  v: 1;
  u: string;
  exp: number;
  ph: string;
}

export type OpenListAuthIdentity =
  | { kind: 'guest' }
  | { kind: 'admin'; username: string }
  | { kind: 'invalid' };

function tokenTtlSeconds(env: Env): number {
  const parsed = Number(env.SESSION_TTL_SECONDS);
  return Number.isFinite(parsed) && parsed > 0 ? Math.floor(parsed) : DEFAULT_TTL_SECONDS;
}

async function passwordFingerprint(env: Env): Promise<string> {
  return (await sha256Hex(env.ADMIN_PASSWORD_HASH)).slice(0, 16);
}

async function signWithDomain(
  sessionSecret: string,
  domain: 'openlist-api-token' | 'file-download-sign',
  message: string,
): Promise<string> {
  const key = await deriveSessionHmacKey(sessionSecret, domain);
  const signature = await crypto.subtle.sign('HMAC', key, encoder.encode(message));
  return bytesToBase64Url(new Uint8Array(signature));
}

export async function issueOpenListToken(
  env: Env,
  username: string,
  nowSeconds = Math.floor(Date.now() / 1000),
): Promise<string> {
  const payload: OpenListTokenPayload = {
    v: 1,
    u: username,
    exp: nowSeconds + tokenTtlSeconds(env),
    ph: await passwordFingerprint(env),
  };
  const payloadJson = JSON.stringify(payload);
  const payloadB64 = encodeUtf8Base64Url(payloadJson);
  const sigB64 = await signWithDomain(env.SESSION_SECRET, 'openlist-api-token', payloadJson);
  return `${TOKEN_PREFIX}.${payloadB64}.${sigB64}`;
}

export async function verifyOpenListToken(
  env: Env,
  authorizationHeader: string | null,
  nowSeconds = Math.floor(Date.now() / 1000),
): Promise<OpenListAuthIdentity> {
  if (!authorizationHeader || !authorizationHeader.trim()) {
    return { kind: 'guest' };
  }

  const raw = authorizationHeader.trim().replace(/^Bearer\s+/i, '').trim();
  if (!raw) {
    return { kind: 'invalid' };
  }

  const parts = raw.split('.');
  if (parts.length !== 3 || parts[0] !== TOKEN_PREFIX || !parts[1] || !parts[2]) {
    return { kind: 'invalid' };
  }

  const [, payloadB64, sigB64] = parts;
  let payloadJson: string;
  try {
    payloadJson = decodeUtf8Base64Url(payloadB64);
    if (encodeUtf8Base64Url(payloadJson) !== payloadB64) {
      return { kind: 'invalid' };
    }
  } catch {
    return { kind: 'invalid' };
  }

  const expectedSig = await signWithDomain(env.SESSION_SECRET, 'openlist-api-token', payloadJson);
  if (!timingSafeEqualStrings(sigB64, expectedSig)) {
    return { kind: 'invalid' };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(payloadJson);
  } catch {
    return { kind: 'invalid' };
  }

  if (!isRecord(parsed) || parsed.v !== 1) {
    return { kind: 'invalid' };
  }
  const expectedUsername = env.ADMIN_USERNAME || 'admin';
  if (
    typeof parsed.u !== 'string'
    || parsed.u !== expectedUsername
    || typeof parsed.exp !== 'number'
    || !Number.isFinite(parsed.exp)
    || parsed.exp <= nowSeconds
    || typeof parsed.ph !== 'string'
  ) {
    return { kind: 'invalid' };
  }

  const expectedPh = await passwordFingerprint(env);
  if (!timingSafeEqualStrings(parsed.ph, expectedPh)) {
    return { kind: 'invalid' };
  }

  return { kind: 'admin', username: parsed.u };
}

export async function signFileDownload(
  env: Env,
  externalId: string,
  mountUpdatedAt: string,
  ttlSeconds = DEFAULT_DOWNLOAD_SIGN_TTL_SECONDS,
  nowSeconds = Math.floor(Date.now() / 1000),
): Promise<string> {
  const exp = nowSeconds + ttlSeconds;
  const sig = await signWithDomain(
    env.SESSION_SECRET,
    'file-download-sign',
    `${externalId}:${mountUpdatedAt}:${exp}`,
  );
  return `${exp}.${sig}`;
}

export async function verifyFileDownload(
  env: Env,
  externalId: string,
  mountUpdatedAt: string,
  token: string | null,
  nowSeconds = Math.floor(Date.now() / 1000),
): Promise<boolean> {
  if (!token) return false;
  const parts = token.split('.');
  if (parts.length !== 2 || !parts[0] || !parts[1]) return false;

  const [expText, sig] = parts;
  if (!/^\d+$/.test(expText)) return false;
  const exp = Number(expText);
  if (!Number.isSafeInteger(exp) || exp <= nowSeconds) return false;

  const expectedSig = await signWithDomain(
    env.SESSION_SECRET,
    'file-download-sign',
    `${externalId}:${mountUpdatedAt}:${exp}`,
  );
  return timingSafeEqualStrings(sig, expectedSig);
}
