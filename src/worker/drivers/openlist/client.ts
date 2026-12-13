import {
  authorizationSecrets,
  patchCredentials,
  providerSecrets,
  type StorageCredentials,
} from '../../credentials';
import { HttpError } from '../../http';
import { isRecord } from '../../shared/encoding';
import {
  assertValidRange,
  DEFAULT_METADATA_TIMEOUT_MS,
  DEFAULT_TRANSFER_TIMEOUT_MS,
  fetchWithRetry,
  retryAfterSeconds,
  safeUpstreamResponse,
} from '../../shared/http-client';
import { isPrivateOrReservedHost } from '../../shared/ip';
import { normalizedOrigin, outgoingLoopHeaders } from '../../shared/openlist-loop';
import type { Env } from '../../types';
import type {
  OpenListEnvelope,
  OpenListFsGetData,
  OpenListFsListData,
  OpenListLoginData,
} from './types';

const DOWNLOAD_RESPONSE_HEADERS = [
  'accept-ranges',
  'content-range',
  'content-length',
  'content-type',
  'etag',
  'last-modified',
] as const;

export class OpenListError extends Error {
  constructor(
    public readonly status: number,
    public readonly code: number,
    message: string,
    public readonly retryAfterSeconds: number | null = null,
  ) {
    super(message);
    this.name = 'OpenListError';
  }
}

export interface ValidateRemoteUrlOptions {
  allowQuery?: boolean;
  rejectSelfOrigin?: boolean;
  invalidCode?: string;
  invalidStatus?: number;
}

function isLocalPublicOrigin(env: Env): boolean {
  try {
    const originUrl = new URL(env.PUBLIC_ORIGIN);
    return originUrl.protocol === 'http:' && (originUrl.hostname === 'localhost' || originUrl.hostname === '127.0.0.1');
  } catch {
    return false;
  }
}

export function validateRemoteUrl(
  rawUrl: string,
  env: Env,
  options: ValidateRemoteUrlOptions = {},
): URL {
  const status = options.invalidStatus ?? 400;
  const code = options.invalidCode ?? 'INVALID_MOUNT_CONFIG';

  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new HttpError(status, code, 'OpenList URL is invalid');
  }

  if (url.username || url.password || (!options.allowQuery && (url.search || url.hash))) {
    throw new HttpError(status, code, 'OpenList URL is invalid');
  }

  const hostname = url.hostname.toLowerCase();
  const isLoopback = hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '::1' || hostname === '[::1]';
  const allowLocalDev = isLocalPublicOrigin(env) && isLoopback;

  if (url.protocol === 'http:') {
    if (!allowLocalDev) throw new HttpError(status, code, 'OpenList URL must use HTTPS');
  } else if (url.protocol !== 'https:') {
    throw new HttpError(status, code, 'OpenList URL must use HTTPS');
  }

  if (!allowLocalDev && isPrivateOrReservedHost(hostname)) {
    throw new HttpError(status, code, 'OpenList host is not allowed');
  }

  if (options.rejectSelfOrigin) {
    const selfOrigin = normalizedOrigin(env.PUBLIC_ORIGIN);
    if (selfOrigin && url.origin.toLowerCase() === selfOrigin) {
      throw new HttpError(status, code, 'Cannot mount this iList instance on itself');
    }
  }

  return url;
}

function encodePathSegments(path: string): string {
  const normalized = path.startsWith('/') ? path : `/${path}`;
  if (normalized === '/') return '/';
  return normalized
    .split('/')
    .map((segment, index) => (index === 0 ? '' : encodeURIComponent(segment)))
    .join('/');
}

export interface OpenListClientOptions {
  env: Env;
  mountId: string;
  endpoint: string;
  credentials: StorageCredentials | null;
  fetcher?: typeof fetch;
}

export class OpenListClient {
  private readonly env: Env;
  private readonly mountId: string;
  private readonly endpoint: string;
  private readonly fetcher: typeof fetch;
  private readonly username: string;
  private readonly password: string;
  private readonly staticToken: string;
  private readonly metaPassword: string;
  private activeToken: string;

  readonly hasAuthCredentials: boolean;

  constructor(options: OpenListClientOptions) {
    this.env = options.env;
    this.mountId = options.mountId;
    this.endpoint = options.endpoint.replace(/\/+$/, '');
    this.fetcher = options.fetcher ?? fetch;

    const provider = providerSecrets(options.credentials);
    const auth = authorizationSecrets(options.credentials);

    this.username = typeof provider.username === 'string' ? provider.username.trim() : '';
    this.password = typeof provider.password === 'string' ? provider.password : '';
    this.staticToken = typeof provider.token === 'string' ? provider.token.trim() : '';
    this.metaPassword = typeof provider.metaPassword === 'string' ? provider.metaPassword : '';

    const cachedToken = typeof auth.token === 'string' ? auth.token.trim() : '';
    this.activeToken = this.staticToken || cachedToken;
    this.hasAuthCredentials = Boolean(this.staticToken || this.username);
  }

  private get canLogin(): boolean {
    return Boolean(!this.staticToken && this.username && this.password);
  }

  async login(): Promise<string> {
    if (!this.username || !this.password) {
      throw new OpenListError(401, 401, 'OpenList username or password is missing');
    }
    const data = await this.requestJson<OpenListLoginData>(
      '/auth/login',
      'POST',
      { username: this.username, password: this.password },
      true,
    );
    if (!isRecord(data) || typeof data.token !== 'string' || !data.token) {
      throw new OpenListError(502, 502, 'OpenList login did not return a token');
    }
    this.activeToken = data.token;
    if (this.mountId) {
      await patchCredentials(this.env, this.mountId, { auth: { token: data.token } }).catch(() => undefined);
    }
    return data.token;
  }

  private async requestJson<T>(
    apiPath: string,
    method: 'GET' | 'POST',
    body?: unknown,
    retry = false,
  ): Promise<T> {
    if (!this.activeToken && this.canLogin && !retry && apiPath !== '/auth/login') {
      await this.login();
    }

    const headers: Record<string, string> = {
      ...outgoingLoopHeaders(this.env),
    };
    if (this.activeToken && apiPath !== '/auth/login') {
      headers.authorization = this.activeToken;
    }
    if (body !== undefined) {
      headers['content-type'] = 'application/json';
    }

    const response = await fetchWithRetry(this.fetcher, `${this.endpoint}/api${apiPath}`, {
      method,
      headers,
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      timeoutMs: DEFAULT_METADATA_TIMEOUT_MS,
      idempotent: method === 'GET',
    });

    const retryAfter = retryAfterSeconds(response.headers.get('retry-after'));
    if (response.status >= 400) {
      void response.body?.cancel();
      throw new OpenListError(
        response.status,
        response.status,
        `OpenList request failed with status ${response.status}`,
        retryAfter,
      );
    }

    let envelope: OpenListEnvelope<T>;
    try {
      envelope = (await response.json()) as OpenListEnvelope<T>;
    } catch {
      throw new OpenListError(502, 502, 'OpenList returned invalid JSON');
    }

    if (!isRecord(envelope) || typeof envelope.code !== 'number') {
      throw new OpenListError(502, 502, 'OpenList returned an invalid response envelope');
    }

    if (envelope.code === 508) {
      throw new HttpError(508, 'OPENLIST_LOOP_DETECTED', envelope.message || 'Mount loop detected');
    }

    if ((envelope.code === 401 || envelope.code === 403) && !retry && this.canLogin && apiPath !== '/auth/login') {
      await this.login();
      return this.requestJson<T>(apiPath, method, body, true);
    }

    if (envelope.code !== 200) {
      throw new OpenListError(
        200,
        envelope.code,
        typeof envelope.message === 'string' && envelope.message ? envelope.message : `OpenList error ${envelope.code}`,
        retryAfter,
      );
    }

    return envelope.data;
  }

  async list(path: string, page = 1, perPage = 200): Promise<OpenListFsListData> {
    const data = await this.requestJson<OpenListFsListData>('/fs/list', 'POST', {
      path,
      password: this.metaPassword,
      page,
      per_page: perPage,
      refresh: false,
    });
    if (!isRecord(data)) {
      throw new OpenListError(502, 502, 'OpenList list response is invalid');
    }
    return data;
  }

  async get(path: string): Promise<OpenListFsGetData> {
    const data = await this.requestJson<OpenListFsGetData>('/fs/get', 'POST', {
      path,
      password: this.metaPassword,
    });
    if (!isRecord(data) || typeof data.name !== 'string' || typeof data.is_dir !== 'boolean') {
      throw new OpenListError(502, 502, 'OpenList get response is invalid');
    }
    return data;
  }

  async mkdir(path: string): Promise<void> {
    await this.requestJson('/fs/mkdir', 'POST', { path });
  }

  async rename(path: string, name: string): Promise<void> {
    await this.requestJson('/fs/rename', 'POST', { path, name });
  }

  async move(srcDir: string, dstDir: string, names: string[]): Promise<void> {
    await this.requestJson('/fs/move', 'POST', { src_dir: srcDir, dst_dir: dstDir, names });
  }

  async copy(srcDir: string, dstDir: string, names: string[]): Promise<void> {
    await this.requestJson('/fs/copy', 'POST', { src_dir: srcDir, dst_dir: dstDir, names });
  }

  async remove(dir: string, names: string[]): Promise<void> {
    await this.requestJson('/fs/remove', 'POST', { dir, names });
  }

  async put(fullPath: string, body: ReadableStream, contentType: string | null): Promise<void> {
    if (!this.activeToken && this.canLogin) {
      await this.login();
    }

    const headers: Record<string, string> = {
      'file-path': encodePathSegments(fullPath),
      ...outgoingLoopHeaders(this.env),
    };
    if (this.activeToken) headers.authorization = this.activeToken;
    if (this.metaPassword) headers.password = this.metaPassword;
    if (contentType) headers['content-type'] = contentType;

    const response = await fetchWithRetry(this.fetcher, `${this.endpoint}/api/fs/put`, {
      method: 'PUT',
      headers,
      body,
      timeoutMs: DEFAULT_TRANSFER_TIMEOUT_MS,
      maxRetries: 0,
      idempotent: false,
    });

    if (response.status >= 400) {
      void response.body?.cancel();
      throw new OpenListError(response.status, response.status, `OpenList upload failed with status ${response.status}`);
    }

    let envelope: OpenListEnvelope<unknown>;
    try {
      envelope = (await response.json()) as OpenListEnvelope<unknown>;
    } catch {
      throw new OpenListError(502, 502, 'OpenList upload returned invalid JSON');
    }

    if (!isRecord(envelope) || typeof envelope.code !== 'number') {
      throw new OpenListError(502, 502, 'OpenList upload returned an invalid response');
    }

    if (envelope.code === 508) {
      throw new HttpError(508, 'OPENLIST_LOOP_DETECTED', envelope.message || 'Mount loop detected');
    }

    if ((envelope.code === 401 || envelope.code === 403) && this.canLogin) {
      this.activeToken = '';
      if (this.mountId) {
        await patchCredentials(this.env, this.mountId, { auth: null }).catch(() => undefined);
      }
    }

    if (envelope.code !== 200) {
      throw new OpenListError(
        200,
        envelope.code,
        typeof envelope.message === 'string' && envelope.message ? envelope.message : `OpenList upload failed (${envelope.code})`,
      );
    }
  }

  resolveDownloadUrl(path: string, rawUrl?: string, sign?: string): string {
    const candidate = rawUrl
      ? new URL(rawUrl, `${this.endpoint}/`).toString()
      : `${this.endpoint}/d${encodePathSegments(path)}${sign ? `?sign=${encodeURIComponent(sign)}` : ''}`;

    const validated = validateRemoteUrl(candidate, this.env, {
      allowQuery: true,
      invalidStatus: 502,
      invalidCode: 'OPENLIST_UPSTREAM_FAILED',
    });
    return validated.toString();
  }

  async downloadStream(downloadUrl: string, range?: string | null): Promise<Response> {
    const checkedRange = assertValidRange(range ?? null);
    const headers: Record<string, string> = {
      ...outgoingLoopHeaders(this.env),
    };
    if (checkedRange) {
      headers.range = checkedRange;
    }

    const response = await fetchWithRetry(this.fetcher, downloadUrl, {
      method: 'GET',
      headers,
      redirect: 'follow',
      timeoutMs: DEFAULT_TRANSFER_TIMEOUT_MS,
      maxRetries: 1,
    });

    if (!response.ok && response.status !== 206 && response.status !== 304) {
      const retryAfter = retryAfterSeconds(response.headers.get('retry-after'));
      void response.body?.cancel();
      throw new OpenListError(
        response.status,
        response.status,
        `OpenList file download failed with status ${response.status}`,
        retryAfter,
      );
    }

    return safeUpstreamResponse(response, DOWNLOAD_RESPONSE_HEADERS);
  }
}
