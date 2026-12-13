import { describe, expect, it, vi } from 'vitest';
import { OpenListError } from '../../src/worker/drivers/openlist/client';
import { OpenListDriver, type OpenListDriverClient } from '../../src/worker/drivers/openlist/driver';
import { driverRegistry } from '../../src/worker/drivers/registry';
import type { Mount } from '../../src/worker/types';

function makeMount(config: Record<string, unknown> = {}): Mount {
  return {
    id: 'mount-openlist',
    name: 'Remote List',
    mountPath: '/remote',
    driverType: 'openlist',
    provider: 'openlist',
    enabled: true,
    isPublic: true,
    sortOrder: 0,
    rootItemId: null,
    config: {
      endpoint: 'https://openlist.example',
      rootPath: '/shared',
      downloadMode: 'redirect',
      ...config,
    },
    createdAt: '2026-08-01T00:00:00.000Z',
    updatedAt: '2026-08-01T00:00:00.000Z',
  };
}

function makeClient(overrides: Partial<OpenListDriverClient> = {}): OpenListDriverClient {
  return {
    hasAuthCredentials: true,
    list: vi.fn(async () => ({ content: [], total: 0 })),
    get: vi.fn(async (path: string) => ({
      name: path.split('/').pop() || 'shared',
      size: 12,
      is_dir: false,
      modified: '2026-08-01T00:00:00.000Z',
      raw_url: 'https://cdn.example/file.txt?token=123',
    })),
    mkdir: vi.fn(async () => undefined),
    rename: vi.fn(async () => undefined),
    move: vi.fn(async () => undefined),
    copy: vi.fn(async () => undefined),
    remove: vi.fn(async () => undefined),
    put: vi.fn(async () => undefined),
    resolveDownloadUrl: vi.fn((_path, rawUrl) => rawUrl ?? 'https://openlist.example/d/shared/file.txt'),
    downloadStream: vi.fn(async () => new Response('streamed-body', {
      status: 200,
      headers: { 'content-type': 'text/plain', 'content-length': '13' },
    })),
    ...overrides,
  };
}

describe('OpenList storage driver', () => {
  it('registers openlist in driverRegistry and exposes capabilities based on auth credentials', () => {
    expect(driverRegistry.openlist).toBeTypeOf('function');

    const authDriver = new OpenListDriver(makeMount(), makeClient({ hasAuthCredentials: true }));
    expect(authDriver.capabilities).toEqual(
      new Set(['list', 'download', 'upload', 'createFolder', 'rename', 'move', 'copy', 'delete']),
    );

    const guestDriver = new OpenListDriver(makeMount(), makeClient({ hasAuthCredentials: false }));
    expect(guestDriver.capabilities).toEqual(new Set(['list', 'download']));
  });

  it('scopes paths under rootPath, handles pagination, and resolves breadcrumbs', async () => {
    const client = makeClient({
      list: vi.fn(async (_path, page = 1) => ({
        content: [
          { name: page === 1 ? 'a.txt' : 'b.txt', size: 5, is_dir: false, modified: '2026-08-01T00:00:00.000Z' },
        ],
        total: 2,
      })),
      get: vi.fn(async (path: string) => ({
        name: 'report.pdf',
        size: 100,
        is_dir: false,
        modified: '2026-08-01T00:00:00.000Z',
        raw_url: `https://cdn.example${path}`,
      })),
    });

    const driver = new OpenListDriver(makeMount({ rootPath: '/shared' }), client);
    const page1 = await driver.list(driver.rootId, undefined, 1);
    expect(page1.items).toHaveLength(1);
    expect(page1.items[0]!.name).toBe('a.txt');
    expect(page1.nextCursor).toBe('2');

    const page2 = await driver.list(driver.rootId, page1.nextCursor!, 1);
    expect(page2.items[0]!.name).toBe('b.txt');
    expect(page2.nextCursor).toBeNull();

    await expect(driver.list(driver.rootId, 'invalid-cursor')).rejects.toMatchObject({ code: 'INVALID_CURSOR' });

    const chain = await driver.resolvePath(['docs', 'report.pdf']);
    expect(client.get).toHaveBeenCalledWith('/shared/docs/report.pdf');
    expect(chain.map((item) => item.name)).toEqual(['Remote List', 'docs', 'report.pdf']);
    expect(chain[2]!.contentType).toBe('application/pdf');

    const outsideId = new OpenListDriver(makeMount({ rootPath: '/' }), client).itemId('/other/secret.txt', 'file');
    await expect(driver.stat(outsideId)).rejects.toMatchObject({ code: 'INVALID_ITEM_ID' });

    const folderId = driver.itemId('/shared/docs', 'folder');
    await expect(driver.isWithin(chain[2]!.id, folderId)).resolves.toBe(true);
    await expect(driver.isWithin(folderId, chain[2]!.id)).resolves.toBe(false);
  });

  it('uses 302 redirect by default and streams when downloadMode is proxy or preview=1', async () => {
    const client = makeClient();
    const redirectDriver = new OpenListDriver(makeMount({ downloadMode: 'redirect' }), client);
    const fileId = redirectDriver.itemId('/shared/note.txt', 'file');

    const redirectResult = await redirectDriver.getDownload(fileId, new Request('https://ilist.example/file/id/note.txt'));
    expect(redirectResult).toEqual({ kind: 'redirect', url: 'https://cdn.example/file.txt?token=123' });

    const previewResult = await redirectDriver.getDownload(fileId, new Request('https://ilist.example/file/id/note.txt?preview=1'));
    expect(previewResult.kind).toBe('stream');
    expect(client.downloadStream).toHaveBeenCalledWith('https://cdn.example/file.txt?token=123', null);

    const headResult = await redirectDriver.getDownload(fileId, new Request('https://ilist.example/file/id/note.txt', { method: 'HEAD' }));
    expect(headResult.kind).toBe('stream');
    if (headResult.kind === 'stream') {
      expect(headResult.response.headers.get('content-length')).toBe('12');
    }

    const proxyDriver = new OpenListDriver(makeMount({ downloadMode: 'proxy' }), client);
    const proxyResult = await proxyDriver.getDownload(fileId, new Request('https://ilist.example/file/id/note.txt', {
      headers: { range: 'bytes=0-3' },
    }));
    expect(proxyResult.kind).toBe('stream');
    expect(client.downloadStream).toHaveBeenLastCalledWith('https://cdn.example/file.txt?token=123', 'bytes=0-3');
  });

  it('delegates write operations, blocks self-nesting moves, and maps errors', async () => {
    const client = makeClient();
    const driver = new OpenListDriver(makeMount({ rootPath: '/shared' }), client);

    const createdFolder = await driver.createFolder(driver.rootId, 'Docs');
    expect(client.mkdir).toHaveBeenCalledWith('/shared/Docs');

    const subFolder = await driver.createFolder(createdFolder.id, 'Sub');
    await expect(driver.move(createdFolder.id, subFolder.id)).rejects.toMatchObject({ code: 'INVALID_STORAGE_DESTINATION' });
    await expect(driver.copy(createdFolder.id, subFolder.id)).rejects.toMatchObject({ code: 'INVALID_STORAGE_DESTINATION' });

    const uploaded = await driver.upload(createdFolder.id, 'hello.txt', new ReadableStream(), 'text/plain');
    expect(client.put).toHaveBeenCalledWith('/shared/Docs/hello.txt', expect.any(ReadableStream), 'text/plain');

    const renamed = await driver.rename(uploaded.id, 'world.txt');
    expect(client.rename).toHaveBeenCalledWith('/shared/Docs/hello.txt', 'world.txt');
    expect(renamed.name).toBe('world.txt');

    await driver.copy(renamed.id, subFolder.id);
    expect(client.copy).toHaveBeenCalledWith('/shared/Docs', '/shared/Docs/Sub', ['world.txt']);

    await driver.move(renamed.id, subFolder.id);
    expect(client.move).toHaveBeenCalledWith('/shared/Docs', '/shared/Docs/Sub', ['world.txt']);

    await driver.remove(renamed.id);
    expect(client.remove).toHaveBeenCalledWith('/shared/Docs', ['world.txt']);

    const guestDriver = new OpenListDriver(makeMount(), makeClient({ hasAuthCredentials: false }));
    await expect(guestDriver.createFolder(guestDriver.rootId, 'No')).rejects.toMatchObject({ code: 'OPERATION_UNSUPPORTED' });

    const errDriver = new OpenListDriver(makeMount(), makeClient({
      get: vi.fn(async () => { throw new OpenListError(200, 409, 'file already exists'); }),
    }));
    await expect(errDriver.stat(errDriver.itemId('/shared/a.txt', 'file'))).rejects.toMatchObject({ code: 'ENTRY_NAME_CONFLICT' });
  });
});
