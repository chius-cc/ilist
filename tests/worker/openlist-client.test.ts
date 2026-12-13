import { env } from 'cloudflare:test';
import { describe, expect, it, vi } from 'vitest';
import { getCredentials, putCredentials } from '../../src/worker/credentials';
import { OpenListClient, OpenListError, validateRemoteUrl } from '../../src/worker/drivers/openlist/client';
import { HttpError } from '../../src/worker/http';
import { createMount } from '../../src/worker/mounts';
import type { Env } from '../../src/worker/types';

const workerEnv = () => env as unknown as Env;

describe('OpenList API client', () => {
  it('logs in automatically, caches the token in D1 credentials, and re-authenticates once on 401/403', async () => {
    const db = workerEnv().DB;
    await db.prepare('DELETE FROM storage_credentials').run();
    await db.prepare('DELETE FROM mounts').run();
    const mount = await createMount(db, {
      name: 'Remote OpenList',
      mountPath: '/remote',
      driverType: 'openlist',
      provider: 'openlist',
      config: { endpoint: 'https://openlist.example', rootPath: '/', downloadMode: 'redirect' },
    });
    await putCredentials(workerEnv(), mount.id, {
      provider: { username: 'alice', password: 'secret-password', metaPassword: 'dir-pass' },
      auth: { token: 'stale-token' },
    });

    let loginCount = 0;
    const calls: Array<{ url: string; auth: string | null; headers: Headers }> = [];
    const fetcher = vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
      const url = String(input);
      const headers = new Headers(init.headers);
      calls.push({ url, auth: headers.get('authorization'), headers });

      if (url.endsWith('/api/auth/login')) {
        loginCount += 1;
        return Response.json({ code: 200, message: 'success', data: { token: `fresh-token-${loginCount}` } });
      }
      if (url.endsWith('/api/fs/list')) {
        if (headers.get('authorization') === 'stale-token') {
          return Response.json({ code: 401, message: 'token expired', data: null });
        }
        return Response.json({
          code: 200,
          message: 'success',
          data: { content: [{ name: 'readme.md', size: 10, is_dir: false }], total: 1 },
        });
      }
      throw new Error(`Unexpected URL: ${url}`);
    });

    const client = new OpenListClient({
      env: workerEnv(),
      mountId: mount.id,
      endpoint: 'https://openlist.example/',
      credentials: await getCredentials(workerEnv(), mount.id),
      fetcher,
    });

    const result = await client.list('/docs', 1, 50);
    expect(result.content).toHaveLength(1);
    expect(loginCount).toBe(1);
    expect(calls[0]!.auth).toBe('stale-token');
    expect(calls[1]!.url).toBe('https://openlist.example/api/auth/login');
    expect(calls[2]!.auth).toBe('fresh-token-1');
    expect(calls[2]!.headers.get('x-ilist-hop')).toBe('1');
    expect(calls[2]!.headers.get('x-ilist-trace')).toBe('https://ilist.example');

    const stored = await getCredentials(workerEnv(), mount.id);
    expect(stored?.auth).toEqual({ token: 'fresh-token-1' });
  });

  it('supports guest read-only requests without sending Authorization', async () => {
    const fetcher = vi.fn(async (_input: RequestInfo | URL, init: RequestInit = {}) => {
      const headers = new Headers(init.headers);
      expect(headers.get('authorization')).toBeNull();
      return Response.json({
        code: 200,
        message: 'success',
        data: { content: [], total: 0 },
      });
    });

    const client = new OpenListClient({
      env: workerEnv(),
      mountId: 'guest-mount',
      endpoint: 'https://public.openlist.example',
      credentials: null,
      fetcher,
    });

    expect(client.hasAuthCredentials).toBe(false);
    await expect(client.list('/', 1, 200)).resolves.toEqual({ content: [], total: 0 });
  });

  it('percent-encodes UTF-8 File-Path headers during PUT upload', async () => {
    let capturedHeaders: Headers | null = null;
    const fetcher = vi.fn(async (_input: RequestInfo | URL, init: RequestInit = {}) => {
      capturedHeaders = new Headers(init.headers);
      return Response.json({ code: 200, message: 'success', data: null });
    });

    const client = new OpenListClient({
      env: workerEnv(),
      mountId: 'm1',
      endpoint: 'https://openlist.example',
      credentials: { provider: { token: 'static-token', metaPassword: 'mp' } },
      fetcher,
    });

    const body = new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode('hello'));
        controller.close();
      },
    });
    await client.put('/资料/测试 文件.txt', body, 'text/plain');

    expect(capturedHeaders).not.toBeNull();
    expect(capturedHeaders!.get('file-path')).toBe('/%E8%B5%84%E6%96%99/%E6%B5%8B%E8%AF%95%20%E6%96%87%E4%BB%B6.txt');
    expect(capturedHeaders!.get('authorization')).toBe('static-token');
    expect(capturedHeaders!.get('password')).toBe('mp');
    expect(capturedHeaders!.get('content-type')).toBe('text/plain');
  });

  it('validates remote URLs and blocks SSRF targets and self-mounts', () => {
    const testEnv = workerEnv();
    expect(() => validateRemoteUrl('http://openlist.example', testEnv)).toThrowError(HttpError);
    expect(() => validateRemoteUrl('https://127.0.0.1/api', testEnv)).toThrowError(HttpError);
    expect(() => validateRemoteUrl('https://169.254.169.254/latest', testEnv)).toThrowError(HttpError);
    expect(() => validateRemoteUrl('https://10.0.0.1', testEnv)).toThrowError(HttpError);
    expect(() => validateRemoteUrl('https://user:pass@openlist.example', testEnv)).toThrowError(HttpError);
    expect(() => validateRemoteUrl('https://ilist.example', testEnv, { rejectSelfOrigin: true })).toThrowError(HttpError);

    const client = new OpenListClient({
      env: testEnv,
      mountId: 'm1',
      endpoint: 'https://openlist.example',
      credentials: null,
    });
    expect(() => client.resolveDownloadUrl('/a.txt', 'http://192.168.1.1/a.txt')).toThrowError(HttpError);
    expect(client.resolveDownloadUrl('/a.txt', '/d/a.txt?sign=abc')).toBe('https://openlist.example/d/a.txt?sign=abc');
  });

  it('maps loop responses and upstream JSON errors appropriately', async () => {
    const loopFetcher = vi.fn(async () => Response.json({ code: 508, message: 'Mount loop detected', data: null }));
    const loopClient = new OpenListClient({
      env: workerEnv(),
      mountId: 'm1',
      endpoint: 'https://openlist.example',
      credentials: null,
      fetcher: loopFetcher,
    });
    await expect(loopClient.list('/')).rejects.toMatchObject({ status: 508, code: 'OPENLIST_LOOP_DETECTED' });

    const errorFetcher = vi.fn(async () => Response.json({ code: 404, message: 'object not found', data: null }));
    const errClient = new OpenListClient({
      env: workerEnv(),
      mountId: 'm1',
      endpoint: 'https://openlist.example',
      credentials: null,
      fetcher: errorFetcher,
    });
    await expect(errClient.get('/missing.txt')).rejects.toBeInstanceOf(OpenListError);
  });
});
