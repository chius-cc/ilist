import { SELF, env } from 'cloudflare:test';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { createOpenListDriver } from '../../src/worker/drivers/openlist/driver';
import { driverRegistry } from '../../src/worker/drivers/registry';
import type { StorageDriver, StorageItem } from '../../src/worker/drivers/types';
import { HttpError } from '../../src/worker/http';
import { createMount } from '../../src/worker/mounts';
import { issueOpenListToken, signFileDownload } from '../../src/worker/openlist-auth';
import { routeRequest } from '../../src/worker/router';
import type { Env } from '../../src/worker/types';

const origin = 'https://ilist.example';
const workerEnv = () => env as unknown as Env;
const originalS3Factory = driverRegistry.s3;
const originalOneDriveFactory = driverRegistry.onedrive;

function setupInMemoryDriver(initialFiles: Record<string, string> = { 'hello.txt': 'hello world' }) {
  const items = new Map<string, StorageItem>([
    ['root', { id: 'root', parentId: null, name: 'Cloud', kind: 'folder', size: null, contentType: null, modifiedAt: '2026-08-01T00:00:00.000Z', etag: null }],
  ]);
  const contents = new Map<string, { body: string; contentType: string }>();

  for (const [name, body] of Object.entries(initialFiles)) {
    const id = `file-${name}`;
    items.set(id, {
      id,
      parentId: 'root',
      name,
      kind: 'file',
      size: new TextEncoder().encode(body).byteLength,
      contentType: 'text/plain',
      modifiedAt: '2026-08-01T00:00:00.000Z',
      etag: 'etag-1',
    });
    contents.set(id, { body, contentType: 'text/plain' });
  }

  const findPathSegments = (segments: string[]): StorageItem[] => {
    const root = items.get('root')!;
    const chain: StorageItem[] = [root];
    let parentId = 'root';
    for (let index = 0; index < segments.length; index += 1) {
      const seg = segments[index]!;
      const isLast = index === segments.length - 1;
      const found = [...items.values()].find((item) => item.parentId === parentId && item.name === seg && (isLast || item.kind === 'folder'));
      if (!found) throw new HttpError(404, 'ENTRY_NOT_FOUND', 'Entry not found');
      chain.push(found);
      parentId = found.id;
    }
    return chain;
  };

  const driver: StorageDriver = {
    rootId: 'root',
    capabilities: new Set(['list', 'download', 'upload', 'createFolder', 'rename', 'move', 'copy', 'delete']),
    isWithin: async (itemId, ancestorId) => {
      let current = items.get(itemId);
      while (current) {
        if (current.id === ancestorId) return true;
        if (!current.parentId) return false;
        current = items.get(current.parentId);
      }
      return false;
    },
    resolvePath: async (segments) => findPathSegments(segments),
    list: async (parentId) => ({
      items: [...items.values()].filter((item) => item.parentId === parentId),
      nextCursor: null,
    }),
    stat: async (itemId) => {
      const item = items.get(itemId);
      if (!item) throw new HttpError(404, 'ENTRY_NOT_FOUND', 'Entry not found');
      return item;
    },
    getDownload: async (itemId, request) => {
      const stored = contents.get(itemId);
      if (!stored) throw new HttpError(404, 'ENTRY_NOT_FOUND', 'Entry not found');
      const bytes = new TextEncoder().encode(stored.body);
      const rangeHeader = request.headers.get('range');
      if (rangeHeader) {
        const match = /^bytes=(\d+)-(\d*)$/i.exec(rangeHeader.trim());
        if (match) {
          const start = Number(match[1]);
          const end = match[2] ? Math.min(Number(match[2]), bytes.byteLength - 1) : bytes.byteLength - 1;
          return {
            kind: 'stream',
            response: new Response(bytes.slice(start, end + 1), {
              status: 206,
              headers: {
                'accept-ranges': 'bytes',
                'content-range': `bytes ${start}-${end}/${bytes.byteLength}`,
                'content-length': String(end - start + 1),
                'content-type': stored.contentType,
              },
            }),
          };
        }
      }
      return {
        kind: 'stream',
        response: new Response(bytes, {
          status: 200,
          headers: { 'content-length': String(bytes.byteLength), 'content-type': stored.contentType },
        }),
      };
    },
    createFolder: async (parentId, name) => {
      const id = `folder-${crypto.randomUUID()}`;
      const folder: StorageItem = { id, parentId, name, kind: 'folder', size: null, contentType: null, modifiedAt: '2026-08-01T00:00:00.000Z', etag: null };
      items.set(id, folder);
      return folder;
    },
    upload: async (parentId, name, stream, contentType) => {
      const text = await new Response(stream).text();
      const id = `file-${crypto.randomUUID()}`;
      const file: StorageItem = {
        id,
        parentId,
        name,
        kind: 'file',
        size: new TextEncoder().encode(text).byteLength,
        contentType: contentType ?? 'text/plain',
        modifiedAt: '2026-08-01T00:00:00.000Z',
        etag: 'etag',
      };
      items.set(id, file);
      contents.set(id, { body: text, contentType: contentType ?? 'text/plain' });
      return file;
    },
    rename: async (itemId, name) => {
      const item = items.get(itemId);
      if (!item) throw new HttpError(404, 'ENTRY_NOT_FOUND', 'Entry not found');
      const updated = { ...item, name };
      items.set(itemId, updated);
      return updated;
    },
    move: async (itemId, destinationId) => {
      const item = items.get(itemId);
      if (!item) throw new HttpError(404, 'ENTRY_NOT_FOUND', 'Entry not found');
      const updated = { ...item, parentId: destinationId };
      items.set(itemId, updated);
      return updated;
    },
    copy: async (itemId, destinationParentId) => {
      const item = items.get(itemId);
      if (!item) throw new HttpError(404, 'ENTRY_NOT_FOUND', 'Entry not found');
      const newId = `copy-${crypto.randomUUID()}`;
      const copied = { ...item, id: newId, parentId: destinationParentId };
      items.set(newId, copied);
      const data = contents.get(itemId);
      if (data) contents.set(newId, { ...data });
      return copied;
    },
    remove: async (itemId) => {
      items.delete(itemId);
      contents.delete(itemId);
    },
  };

  return driver;
}

describe('OpenList V3 server compatibility API', () => {
  beforeEach(async () => {
    const db = workerEnv().DB;
    await db.prepare('DELETE FROM storage_credentials').run();
    await db.prepare('DELETE FROM mounts').run();
    await db.prepare('DELETE FROM auth_rate_limits').run();
  });

  afterEach(() => {
    driverRegistry.s3 = originalS3Factory;
    driverRegistry.onedrive = originalOneDriveFactory;
  });

  it('exposes /api/public/settings, /api/me, and /api/auth/login with HTTP 200 envelopes and password-bound tokens', async () => {
    const settingsRes = await SELF.fetch(`${origin}/api/public/settings`);
    expect(settingsRes.status).toBe(200);
    await expect(settingsRes.json()).resolves.toMatchObject({
      code: 200,
      data: { allow_mounted: 'true' },
    });

    const guestMe = await SELF.fetch(`${origin}/api/me`);
    expect(guestMe.status).toBe(200);
    await expect(guestMe.json()).resolves.toMatchObject({
      code: 200,
      data: { username: 'guest', role: 1 },
    });

    const badLogin = await SELF.fetch(`${origin}/api/auth/login`, {
      method: 'POST',
      headers: { 'CF-Connecting-IP': '198.51.100.1', 'content-type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: 'wrong' }),
    });
    expect(badLogin.status).toBe(200);
    await expect(badLogin.json()).resolves.toMatchObject({ code: 401 });

    const goodLogin = await SELF.fetch(`${origin}/api/auth/login`, {
      method: 'POST',
      headers: { 'CF-Connecting-IP': '198.51.100.2', 'content-type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: 'test-password' }),
    });
    expect(goodLogin.status).toBe(200);
    const loginPayload = (await goodLogin.json()) as { code: number; data: { token: string } };
    expect(loginPayload.code).toBe(200);
    const token = loginPayload.data.token;

    const adminMe = await SELF.fetch(`${origin}/api/me`, {
      headers: { authorization: token },
    });
    expect(adminMe.status).toBe(200);
    await expect(adminMe.json()).resolves.toMatchObject({
      code: 200,
      data: { username: 'admin', role: 2 },
    });

    const invalidMe = await SELF.fetch(`${origin}/api/me`, {
      headers: { authorization: 'ol1.bad.token' },
    });
    expect(invalidMe.status).toBe(200);
    await expect(invalidMe.json()).resolves.toMatchObject({ code: 401 });

    // Password hash rotation invalidates previously issued tokens.
    const rotatedRes = await routeRequest(new Request(`${origin}/api/me`, {
      headers: { authorization: token },
    }), { ...workerEnv(), ADMIN_PASSWORD_HASH: 'pbkdf2:100000:0000:1111' });
    expect(rotatedRes.status).toBe(200);
    await expect(rotatedRes.json()).resolves.toMatchObject({ code: 401 });
  });

  it('enforces auth rate limiting on /api/auth/login returning HTTP 200 with code 429', async () => {
    let now = 50_000;
    const options = {
      passwordAuthentication: {
        now: () => now,
        clientIp: '198.51.100.9',
        verifyPasswordDetailed: async () => ({ valid: false, needsUpgrade: false }),
      },
    };
    const attempt = () => routeRequest(new Request(`${origin}/api/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username: 'admin', password: 'wrong' }),
    }), workerEnv(), options);

    for (const delay of [0, 1, 2, 4, 8]) {
      now += delay;
      const res = await attempt();
      expect(res.status).toBe(200);
      await expect(res.json()).resolves.toMatchObject({ code: 401 });
    }
    now += 8;
    const limited = await attempt();
    expect(limited.status).toBe(200);
    await expect(limited.json()).resolves.toMatchObject({ code: 429 });
  });

  it('lists root mountPath segments, protects private mounts, and signs private raw_url downloads', async () => {
    const db = workerEnv().DB;
    await createMount(db, {
      name: 'Public Display Name',
      mountPath: '/public-slug',
      driverType: 's3',
      provider: 'custom',
      isPublic: true,
    });
    const privateMount = await createMount(db, {
      name: 'Private Display Name',
      mountPath: '/private-slug',
      driverType: 's3',
      provider: 'custom',
      isPublic: false,
    });
    const driver = setupInMemoryDriver({ 'secret.txt': 'top-secret' });
    driverRegistry.s3 = () => driver;

    // Guest sees only public mount, with name equal to mountPath segment (not mount.name).
    const guestRoot = await SELF.fetch(`${origin}/api/fs/list`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ path: '/', page: 1, per_page: 0 }),
    });
    expect(guestRoot.status).toBe(200);
    await expect(guestRoot.json()).resolves.toMatchObject({
      code: 200,
      data: {
        total: 1,
        write: false,
        content: [expect.objectContaining({ name: 'public-slug', is_dir: true })],
      },
    });

    // Existing GET /api/fs/list route still behaves identically.
    const webUiList = await SELF.fetch(`${origin}/api/fs/list?path=/`);
    expect(webUiList.status).toBe(200);
    await expect(webUiList.json()).resolves.toMatchObject({
      ok: true,
      data: { items: [expect.objectContaining({ name: 'Public Display Name', mountPath: '/public-slug' })] },
    });

    // Guest cannot see private mount.
    const guestPrivate = await SELF.fetch(`${origin}/api/fs/get`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ path: '/private-slug/secret.txt' }),
    });
    expect(guestPrivate.status).toBe(200);
    await expect(guestPrivate.json()).resolves.toMatchObject({ code: 404 });

    // Admin gets signed raw_url for private file, and /file/... honors dl_sign with GET, HEAD, and Range.
    const token = await issueOpenListToken(workerEnv(), 'admin');
    const adminGet = await SELF.fetch(`${origin}/api/fs/get`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
      body: JSON.stringify({ path: '/private-slug/secret.txt' }),
    });
    const getBody = (await adminGet.json()) as { code: number; data: { raw_url: string } };
    expect(getBody.code).toBe(200);
    expect(getBody.data.raw_url).toContain('/api/openlist/raw/');
    expect(getBody.data.raw_url).toContain('dl_sign=');

    const signedGet = await SELF.fetch(getBody.data.raw_url, { headers: { range: 'bytes=0-2' } });
    expect(signedGet.status).toBe(206);
    expect(signedGet.headers.get('cache-control')).toBe('private, no-store');
    expect(signedGet.headers.get('cross-origin-resource-policy')).toBe('cross-origin');
    expect(signedGet.headers.get('access-control-allow-origin')).toBe('*');
    await expect(signedGet.text()).resolves.toBe('top');

    const signedHead = await SELF.fetch(getBody.data.raw_url, { method: 'HEAD' });
    expect(signedHead.status).toBe(200);

    // Private file without dl_sign is rejected with 404 and CORS headers.
    const unsignedUrl = new URL(getBody.data.raw_url);
    unsignedUrl.searchParams.delete('dl_sign');
    const missingSign = await SELF.fetch(unsignedUrl.toString());
    expect(missingSign.status).toBe(404);
    expect(missingSign.headers.get('access-control-allow-origin')).toBe('*');

    // Expired or tampered dl_sign is rejected for guests on private mounts.
    const expiredToken = await signFileDownload(workerEnv(), 'bad', privateMount.updatedAt, -10);
    unsignedUrl.searchParams.set('dl_sign', expiredToken);
    const tampered = await SELF.fetch(unsignedUrl.toString());
    expect(tampered.status).toBe(404);
  });

  it('rejects guest mutations and detects mount loops via headers', async () => {
    const db = workerEnv().DB;
    await createMount(db, {
      name: 'Public',
      mountPath: '/pub',
      driverType: 's3',
      provider: 'custom',
      isPublic: true,
    });
    driverRegistry.s3 = () => setupInMemoryDriver();

    const guestMkdir = await SELF.fetch(`${origin}/api/fs/mkdir`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ path: '/pub/newdir' }),
    });
    expect(guestMkdir.status).toBe(200);
    await expect(guestMkdir.json()).resolves.toMatchObject({ code: 403 });

    const hopLoop = await SELF.fetch(`${origin}/api/fs/list`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-ilist-hop': '3' },
      body: JSON.stringify({ path: '/' }),
    });
    expect(hopLoop.status).toBe(200);
    await expect(hopLoop.json()).resolves.toMatchObject({ code: 508 });

    const traceLoop = await SELF.fetch(`${origin}/api/fs/list`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-ilist-trace': 'https://other.example, https://ilist.example' },
      body: JSON.stringify({ path: '/' }),
    });
    expect(traceLoop.status).toBe(200);
    await expect(traceLoop.json()).resolves.toMatchObject({ code: 508 });
  });

  it('supports end-to-end ilist -> ilist mounting via OpenListDriver for both guest and admin workflows', async () => {
    const db = workerEnv().DB;
    await createMount(db, {
      name: 'Upstream Public',
      mountPath: '/pub',
      driverType: 's3',
      provider: 'custom',
      isPublic: true,
    });
    await createMount(db, {
      name: 'Upstream Private',
      mountPath: '/priv',
      driverType: 's3',
      provider: 'custom',
      isPublic: false,
    });
    const upstreamDriver = setupInMemoryDriver({ 'hello.txt': 'hello from upstream' });
    driverRegistry.s3 = () => upstreamDriver;

    const serverOrigin = 'https://upstream-ilist.example';
    const serverEnv: Env = { ...workerEnv(), PUBLIC_ORIGIN: serverOrigin };
    const clientEnv: Env = { ...workerEnv(), PUBLIC_ORIGIN: 'https://client-ilist.example' };

    const loopbackFetcher: typeof fetch = async (input, init) => {
      const base = input instanceof Request ? input : new Request(String(input), init);
      const headers = new Headers(base.headers);
      headers.set('CF-Connecting-IP', '198.51.100.50');
      return routeRequest(new Request(base, { headers }), serverEnv);
    };

    const clientMount = await createMount(db, {
      name: 'Mounted iList',
      mountPath: '/mounted-ilist',
      driverType: 'openlist',
      provider: 'ilist',
      config: { endpoint: serverOrigin, rootPath: '/priv', downloadMode: 'proxy' },
    });

    // 1. Authenticated admin driver mounts upstream /priv and executes full CRUD + download.
    const adminDriver = createOpenListDriver(
      clientEnv,
      clientMount,
      { provider: { username: 'admin', password: 'test-password' } },
      loopbackFetcher,
    );

    const list1 = await adminDriver.list(adminDriver.rootId);
    expect(list1.items.map((item) => item.name)).toEqual(['hello.txt']);

    const download = await adminDriver.getDownload(list1.items[0]!.id, new Request('https://client-ilist.example/file/id/hello.txt'));
    expect(download.kind).toBe('stream');
    if (download.kind === 'stream') {
      await expect(download.response.text()).resolves.toBe('hello from upstream');
    }

    const folder = await adminDriver.createFolder(adminDriver.rootId, 'docs');
    const archive = await adminDriver.createFolder(adminDriver.rootId, 'archive');
    const uploaded = await adminDriver.upload(
      folder.id,
      '笔记.txt',
      new ReadableStream({
        start(c) {
          c.enqueue(new TextEncoder().encode('你好 ilist'));
          c.close();
        },
      }),
      'text/plain',
    );
    const renamed = await adminDriver.rename(uploaded.id, 'notes.txt');
    await adminDriver.copy(renamed.id, archive.id);
    const moveTarget = await adminDriver.createFolder(adminDriver.rootId, 'moved-dir');
    await adminDriver.move(renamed.id, moveTarget.id);
    const movedItems = await adminDriver.list(moveTarget.id);
    expect(movedItems.items.map((item) => item.name)).toEqual(['notes.txt']);
    const archiveItems = await adminDriver.list(archive.id);
    expect(archiveItems.items.map((item) => item.name)).toEqual(['notes.txt']);

    const resolved = await adminDriver.resolvePath(['archive', 'notes.txt']);
    expect(resolved.map((item) => item.name)).toEqual(['Mounted iList', 'archive', 'notes.txt']);
    await adminDriver.remove(resolved[2]!.id);
    const afterRemove = await adminDriver.list(archive.id);
    expect(afterRemove.items).toHaveLength(0);

    // 2. Guest driver mounts upstream /pub with redirect default and cannot see /priv.
    const guestMount = await createMount(db, {
      name: 'Guest Upstream',
      mountPath: '/guest-ilist',
      driverType: 'openlist',
      provider: 'ilist',
      config: { endpoint: serverOrigin, rootPath: '/', downloadMode: 'redirect' },
    });
    const guestDriver = createOpenListDriver(clientEnv, guestMount, null, loopbackFetcher);
    const guestRoot = await guestDriver.list(guestDriver.rootId);
    expect(guestRoot.items.map((item) => item.name)).toEqual(['pub']);

    const guestChain = await guestDriver.resolvePath(['pub', 'hello.txt']);
    const guestDownload = await guestDriver.getDownload(
      guestChain[2]!.id,
      new Request('https://client-ilist.example/file/id/hello.txt'),
    );
    expect(guestDownload.kind).toBe('redirect');
    if (guestDownload.kind === 'redirect') {
      expect(guestDownload.url).toContain(`${serverOrigin}/api/openlist/raw/`);
      const fetched = await loopbackFetcher(guestDownload.url);
      expect(fetched.status).toBe(200);
      await expect(fetched.text()).resolves.toBe('hello from upstream');
    }
  });

  it('serves /api/openlist/raw/ with CORS, cross-origin CORP, MIME fallback, large text previews, and redirect headers', async () => {
    const db = workerEnv().DB;
    await createMount(db, {
      name: 'Preview S3',
      mountPath: '/preview-s3',
      driverType: 's3',
      provider: 'custom',
      isPublic: true,
    });
    await createMount(db, {
      name: 'Preview Redirect',
      mountPath: '/preview-redirect',
      driverType: 'onedrive',
      provider: 'microsoft-onedrive-personal',
      isPublic: true,
    });

    const largeText = 'a'.repeat(600 * 1024);
    const items = new Map<string, StorageItem>([
      ['root', { id: 'root', parentId: null, name: 'Preview S3', kind: 'folder', size: null, contentType: null, modifiedAt: '2026-08-01T00:00:00.000Z', etag: null }],
      ['f-pdf', { id: 'f-pdf', parentId: 'root', name: 'manual.pdf', kind: 'file', size: 4, contentType: null, modifiedAt: '2026-08-01T00:00:00.000Z', etag: null }],
      ['f-mkv', { id: 'f-mkv', parentId: 'root', name: 'movie.mkv', kind: 'file', size: 4, contentType: 'application/octet-stream', modifiedAt: '2026-08-01T00:00:00.000Z', etag: null }],
      ['f-md', { id: 'f-md', parentId: 'root', name: 'notes.md', kind: 'file', size: largeText.length, contentType: null, modifiedAt: '2026-08-01T00:00:00.000Z', etag: null }],
    ]);
    const bodies = new Map<string, { body: string; headerType: string | null }>([
      ['f-pdf', { body: '%PDF', headerType: 'application/octet-stream' }],
      ['f-mkv', { body: 'mkv!', headerType: 'application/octet-stream' }],
      ['f-md', { body: largeText, headerType: null }],
    ]);

    driverRegistry.s3 = () => ({
      rootId: 'root',
      capabilities: new Set(['list', 'download']),
      isWithin: async () => true,
      resolvePath: async (segments) => {
        const match = [...items.values()].find((item) => item.name === segments[0]);
        if (!match) throw new HttpError(404, 'ENTRY_NOT_FOUND', 'Not found');
        return [items.get('root')!, match];
      },
      list: async () => ({ items: [...items.values()].filter((i) => i.parentId === 'root'), nextCursor: null }),
      stat: async (id) => {
        const item = items.get(id);
        if (!item) throw new HttpError(404, 'ENTRY_NOT_FOUND', 'Not found');
        return item;
      },
      getDownload: async (id) => {
        const entry = bodies.get(id);
        if (!entry) throw new HttpError(404, 'ENTRY_NOT_FOUND', 'Not found');
        const bytes = new TextEncoder().encode(entry.body);
        const headers = new Headers({ 'content-length': String(bytes.byteLength) });
        if (entry.headerType) headers.set('content-type', entry.headerType);
        return { kind: 'stream', response: new Response(bytes, { status: 200, headers }) };
      },
      createFolder: async () => { throw new Error('unused'); },
      upload: async () => { throw new Error('unused'); },
      rename: async () => { throw new Error('unused'); },
      move: async () => { throw new Error('unused'); },
      copy: async () => { throw new Error('unused'); },
      remove: async () => { throw new Error('unused'); },
    });

    driverRegistry.onedrive = () => ({
      rootId: 'od-root',
      capabilities: new Set(['list', 'download']),
      isWithin: async () => true,
      resolvePath: async (segments) => {
        if (segments[0] !== 'clip.mp4') throw new HttpError(404, 'ENTRY_NOT_FOUND', 'Not found');
        return [
          { id: 'od-root', parentId: null, name: 'OD', kind: 'folder', size: null, contentType: null, modifiedAt: null, etag: null },
          { id: 'od-clip', parentId: 'od-root', name: 'clip.mp4', kind: 'file', size: 100, contentType: 'video/mp4', modifiedAt: null, etag: null },
        ];
      },
      list: async () => ({ items: [], nextCursor: null }),
      stat: async (id) => id === 'od-root'
        ? { id: 'od-root', parentId: null, name: 'OD', kind: 'folder', size: null, contentType: null, modifiedAt: null, etag: null }
        : { id: 'od-clip', parentId: 'od-root', name: 'clip.mp4', kind: 'file', size: 100, contentType: 'video/mp4', modifiedAt: null, etag: null },
      getDownload: async () => ({ kind: 'redirect', url: 'https://onedrive-cdn.example/clip.mp4?sig=1' }),
      createFolder: async () => { throw new Error('unused'); },
      upload: async () => { throw new Error('unused'); },
      rename: async () => { throw new Error('unused'); },
      move: async () => { throw new Error('unused'); },
      copy: async () => { throw new Error('unused'); },
      remove: async () => { throw new Error('unused'); },
    });

    const getRawUrl = async (path: string) => {
      const res = await SELF.fetch(`${origin}/api/fs/get`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ path }),
      });
      return ((await res.json()) as { data: { raw_url: string } }).data.raw_url;
    };

    const pdfUrl = await getRawUrl('/preview-s3/manual.pdf');
    const preflight = await SELF.fetch(pdfUrl, {
      method: 'OPTIONS',
      headers: {
        origin: 'https://openlist.example',
        'access-control-request-method': 'GET',
        'access-control-request-headers': 'range',
      },
    });
    expect(preflight.status).toBe(204);
    expect(preflight.headers.get('access-control-allow-origin')).toBe('*');
    expect(preflight.headers.get('access-control-allow-headers')).toContain('Range');
    expect(preflight.headers.get('cross-origin-resource-policy')).toBe('cross-origin');

    const pdfRes = await SELF.fetch(pdfUrl);
    expect(pdfRes.status).toBe(200);
    expect(pdfRes.headers.get('content-type')).toBe('application/pdf');
    expect(pdfRes.headers.get('content-disposition')).toMatch(/^inline;/);
    expect(pdfRes.headers.get('cross-origin-resource-policy')).toBe('cross-origin');
    expect(pdfRes.headers.get('access-control-allow-origin')).toBe('*');
    expect(pdfRes.headers.get('content-security-policy')).toBe("sandbox; default-src 'none'");
    expect(pdfRes.headers.get('x-frame-options')).toBeNull();

    const mkvRes = await SELF.fetch(await getRawUrl('/preview-s3/movie.mkv'));
    expect(mkvRes.status).toBe(200);
    expect(mkvRes.headers.get('content-type')).toBe('video/x-matroska');
    expect(mkvRes.headers.get('content-disposition')).toMatch(/^inline;/);

    const mdRes = await SELF.fetch(await getRawUrl('/preview-s3/notes.md'));
    expect(mdRes.status).toBe(200);
    expect(mdRes.headers.get('content-type')).toBe('text/markdown; charset=utf-8');
    await expect(mdRes.text()).resolves.toHaveLength(600 * 1024);

    const redirectRes = await SELF.fetch(await getRawUrl('/preview-redirect/clip.mp4'), { redirect: 'manual' });
    expect(redirectRes.status).toBe(302);
    expect(redirectRes.headers.get('location')).toBe('https://onedrive-cdn.example/clip.mp4?sig=1');
    expect(redirectRes.headers.get('access-control-allow-origin')).toBe('*');
    expect(redirectRes.headers.get('access-control-expose-headers')).toBe('Location');
    expect(redirectRes.headers.get('cross-origin-resource-policy')).toBe('cross-origin');
  });
});
