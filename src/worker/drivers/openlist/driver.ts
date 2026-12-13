import type { StorageCredentials } from '../../credentials';
import { HttpError } from '../../http';
import { base64UrlToBytes, bytesToBase64Url, isRecord } from '../../shared/encoding';
import { headMetadataResponse } from '../../shared/http-client';
import type { Env, Mount } from '../../types';
import type {
  DownloadResult,
  DriverCapability,
  ListResult,
  StorageDriver,
  StorageItem,
} from '../types';
import { OpenListClient, OpenListError } from './client';
import type { OpenListDownloadMode, OpenListFsGetData, OpenListFsListData, OpenListObj } from './types';

interface ItemIdentity {
  v: 1;
  mount: string;
  path: string;
  kind: 'file' | 'folder';
}

export interface OpenListDriverClient {
  readonly hasAuthCredentials: boolean;
  list(path: string, page?: number, perPage?: number): Promise<OpenListFsListData>;
  get(path: string): Promise<OpenListFsGetData>;
  mkdir(path: string): Promise<void>;
  rename(path: string, name: string): Promise<void>;
  move(srcDir: string, dstDir: string, names: string[]): Promise<void>;
  copy(srcDir: string, dstDir: string, names: string[]): Promise<void>;
  remove(dir: string, names: string[]): Promise<void>;
  put(fullPath: string, body: ReadableStream, contentType: string | null): Promise<void>;
  resolveDownloadUrl(path: string, rawUrl?: string, sign?: string): string;
  downloadStream(downloadUrl: string, range?: string | null): Promise<Response>;
}

const CONTROL_CHARACTERS = /[\u0000-\u001f\u007f]/;

const CONTENT_TYPES: Record<string, string> = {
  avif: 'image/avif',
  css: 'text/css',
  csv: 'text/csv',
  gif: 'image/gif',
  html: 'text/html',
  jpeg: 'image/jpeg',
  jpg: 'image/jpeg',
  js: 'text/javascript',
  json: 'application/json',
  md: 'text/markdown',
  mp3: 'audio/mpeg',
  mp4: 'video/mp4',
  ogg: 'audio/ogg',
  pdf: 'application/pdf',
  png: 'image/png',
  svg: 'image/svg+xml',
  txt: 'text/plain',
  wav: 'audio/wav',
  webm: 'video/webm',
  webp: 'image/webp',
  xml: 'application/xml',
};

function base64UrlEncode(value: string): string {
  return bytesToBase64Url(new TextEncoder().encode(value));
}

function base64UrlDecode(value: string): string {
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(base64UrlToBytes(value));
  } catch {
    throw new HttpError(400, 'INVALID_ITEM_ID', 'Storage item ID is invalid');
  }
}

export function normalizeOpenListRootPath(value: unknown): string {
  if (value === undefined || value === null || value === '') return '/';
  if (typeof value !== 'string' || CONTROL_CHARACTERS.test(value) || value.includes('\\')) {
    throw new HttpError(400, 'INVALID_MOUNT_CONFIG', 'OpenList root path is invalid');
  }
  const withLeading = value.startsWith('/') ? value : `/${value}`;
  const segments = withLeading.split('/').filter(Boolean);
  for (const segment of segments) {
    if (segment === '.' || segment === '..') {
      throw new HttpError(400, 'INVALID_MOUNT_CONFIG', 'OpenList root path is invalid');
    }
  }
  return segments.length === 0 ? '/' : `/${segments.join('/')}`;
}

function validateName(name: string): string {
  const normalized = name.trim();
  if (
    !normalized
    || normalized === '.'
    || normalized === '..'
    || normalized.includes('/')
    || normalized.includes('\\')
    || CONTROL_CHARACTERS.test(normalized)
  ) {
    throw new HttpError(400, 'INVALID_ENTRY_NAME', 'Storage item name is invalid');
  }
  return normalized;
}

function joinPath(base: string, ...segments: string[]): string {
  const clean = segments.filter(Boolean);
  if (clean.length === 0) return base;
  return base === '/' ? `/${clean.join('/')}` : `${base}/${clean.join('/')}`;
}

function parentPathOf(path: string): string {
  if (path === '/') return '/';
  const slash = path.lastIndexOf('/');
  return slash <= 0 ? '/' : path.slice(0, slash);
}

function basenameOf(path: string): string {
  if (path === '/') return '';
  return path.slice(path.lastIndexOf('/') + 1);
}

function guessContentType(name: string): string | null {
  const dot = name.lastIndexOf('.');
  if (dot === -1 || dot === name.length - 1) return null;
  return CONTENT_TYPES[name.slice(dot + 1).toLowerCase()] ?? null;
}

function mapOpenListError(error: unknown): never {
  if (error instanceof HttpError) throw error;
  if (error instanceof OpenListError) {
    const msg = error.message.toLowerCase();
    const details = error.retryAfterSeconds !== null ? { retryAfter: error.retryAfterSeconds } : undefined;
    if (error.code === 401 || error.status === 401) {
      throw new HttpError(401, 'OPENLIST_AUTH_FAILED', 'OpenList authentication failed');
    }
    if (error.code === 403 || error.status === 403) {
      throw new HttpError(403, 'OPENLIST_ACCESS_DENIED', 'OpenList access was denied');
    }
    if (error.code === 409 || /already exists|file exists|conflict/.test(msg)) {
      throw new HttpError(409, 'ENTRY_NAME_CONFLICT', 'Current folder already contains that name');
    }
    if (error.code === 404 || error.status === 404 || /not found|no such|object not found/.test(msg)) {
      throw new HttpError(404, 'STORAGE_ITEM_NOT_FOUND', 'Storage item was not found');
    }
    if (error.code === 429 || error.status === 429) {
      throw new HttpError(503, 'OPENLIST_RATE_LIMITED', 'OpenList upstream is temporarily rate limited', details);
    }
    if (error.code === 508 || error.status === 508) {
      throw new HttpError(508, 'OPENLIST_LOOP_DETECTED', 'OpenList mount loop detected');
    }
    throw new HttpError(502, 'OPENLIST_UPSTREAM_FAILED', error.message || 'OpenList request failed', details);
  }
  throw error;
}

export class OpenListDriver implements StorageDriver {
  readonly capabilities: ReadonlySet<DriverCapability>;
  readonly rootId: string;
  private readonly rootPath: string;
  private readonly downloadMode: OpenListDownloadMode;

  constructor(private readonly mount: Mount, private readonly client: OpenListDriverClient) {
    const config = isRecord(mount.config) ? mount.config : {};
    this.rootPath = normalizeOpenListRootPath(config.rootPath);
    this.downloadMode = config.downloadMode === 'proxy' ? 'proxy' : 'redirect';
    this.capabilities = client.hasAuthCredentials
      ? new Set<DriverCapability>(['list', 'download', 'upload', 'createFolder', 'rename', 'move', 'copy', 'delete'])
      : new Set<DriverCapability>(['list', 'download']);
    this.rootId = this.itemId(this.rootPath, 'folder');
  }

  itemId(path: string, kind: 'file' | 'folder'): string {
    this.assertScopedPath(path);
    return base64UrlEncode(JSON.stringify({ v: 1, mount: this.mount.id, path, kind } satisfies ItemIdentity));
  }

  decodeItemId(id: string): ItemIdentity {
    let value: unknown;
    try {
      value = JSON.parse(base64UrlDecode(id));
    } catch (error) {
      if (error instanceof HttpError) throw error;
      throw new HttpError(400, 'INVALID_ITEM_ID', 'Storage item ID is invalid');
    }
    if (!isRecord(value)) {
      throw new HttpError(400, 'INVALID_ITEM_ID', 'Storage item ID is invalid');
    }
    const identity = value as Partial<ItemIdentity>;
    if (
      identity.v !== 1
      || identity.mount !== this.mount.id
      || typeof identity.path !== 'string'
      || (identity.kind !== 'file' && identity.kind !== 'folder')
    ) {
      throw new HttpError(400, 'INVALID_ITEM_ID', 'Storage item ID is invalid');
    }
    this.assertScopedPath(identity.path);
    return identity as ItemIdentity;
  }

  async list(parentId: string, cursor?: string, limit?: number): Promise<ListResult> {
    try {
      const parent = this.requireFolder(parentId);
      let page = 1;
      if (cursor !== undefined && cursor !== '') {
        if (!/^[1-9]\d*$/.test(cursor)) {
          throw new HttpError(400, 'INVALID_CURSOR', 'Pagination cursor is invalid');
        }
        page = Number(cursor);
        if (!Number.isSafeInteger(page)) {
          throw new HttpError(400, 'INVALID_CURSOR', 'Pagination cursor is invalid');
        }
      }

      const perPage = Math.min(Math.max(1, limit ?? 200), 1000);
      const result = await this.client.list(parent.path, page, perPage);
      const rawItems = Array.isArray(result.content) ? result.content : [];

      const items: StorageItem[] = [];
      for (const entry of rawItems) {
        if (!entry || typeof entry.name !== 'string') continue;
        const name = entry.name;
        if (!name || name === '.' || name === '..' || name.includes('/') || name.includes('\\') || CONTROL_CHARACTERS.test(name)) {
          continue;
        }
        const childPath = joinPath(parent.path, name);
        items.push(this.toStorageItem(entry, childPath, parentId));
      }

      const total = typeof result.total === 'number' && Number.isFinite(result.total) ? result.total : rawItems.length;
      const nextCursor = rawItems.length > 0 && page * perPage < total ? String(page + 1) : null;
      return { items, nextCursor };
    } catch (error) {
      mapOpenListError(error);
    }
  }

  async resolvePath(segments: string[]): Promise<StorageItem[]> {
    try {
      const rootItem = this.syntheticRootItem();
      if (segments.length === 0) return [rootItem];

      const cleanSegments = segments.map((segment) => {
        try {
          return validateName(segment);
        } catch {
          throw new HttpError(404, 'ENTRY_NOT_FOUND', 'Entry not found');
        }
      });

      const targetPath = joinPath(this.rootPath, ...cleanSegments);
      const target = await this.client.get(targetPath);

      const chain: StorageItem[] = [rootItem];
      let parentId = this.rootId;
      for (let index = 0; index < cleanSegments.length - 1; index += 1) {
        const segment = cleanSegments[index]!;
        const folderPath = joinPath(this.rootPath, ...cleanSegments.slice(0, index + 1));
        const folder = this.toItem(folderPath, 'folder', parentId, segment);
        chain.push(folder);
        parentId = folder.id;
      }

      const lastSegment = cleanSegments[cleanSegments.length - 1]!;
      chain.push(this.toStorageItem({ ...target, name: target.name || lastSegment }, targetPath, parentId));
      return chain;
    } catch (error) {
      mapOpenListError(error);
    }
  }

  async stat(itemId: string): Promise<StorageItem> {
    try {
      const identity = this.decodeItemId(itemId);
      if (itemId === this.rootId) {
        return this.syntheticRootItem();
      }
      const info = await this.client.get(identity.path);
      return this.toStorageItem(info, identity.path, this.parentIdOfPath(identity.path));
    } catch (error) {
      mapOpenListError(error);
    }
  }

  async isWithin(itemId: string, ancestorId: string): Promise<boolean> {
    try {
      const item = this.decodeItemId(itemId);
      const ancestor = this.decodeItemId(ancestorId);
      if (itemId === ancestorId) return true;
      if (ancestor.kind !== 'folder') return false;
      return ancestor.path === '/' ? item.path.startsWith('/') : item.path.startsWith(`${ancestor.path}/`);
    } catch (error) {
      if (error instanceof HttpError && error.status === 400) return false;
      throw error;
    }
  }

  async getDownload(itemId: string, request: Request): Promise<DownloadResult> {
    try {
      const identity = this.decodeItemId(itemId);
      if (identity.kind !== 'file') {
        throw new HttpError(400, 'INVALID_STORAGE_OPERATION', 'Folders cannot be downloaded');
      }
      const info = await this.client.get(identity.path);
      if (info.is_dir) {
        throw new HttpError(400, 'INVALID_STORAGE_OPERATION', 'Folders cannot be downloaded');
      }
      const mapped = this.toStorageItem(info, identity.path, this.parentIdOfPath(identity.path));
      if (request.method.toUpperCase() === 'HEAD') {
        return { kind: 'stream', response: headMetadataResponse(mapped) };
      }

      const downloadUrl = this.client.resolveDownloadUrl(identity.path, info.raw_url, info.sign);
      const preview = new URL(request.url).searchParams.get('preview') === '1';
      if (this.downloadMode === 'redirect' && !preview) {
        return { kind: 'redirect', url: downloadUrl };
      }

      return {
        kind: 'stream',
        response: await this.client.downloadStream(downloadUrl, request.headers.get('range')),
      };
    } catch (error) {
      mapOpenListError(error);
    }
  }

  async createFolder(parentId: string, name: string): Promise<StorageItem> {
    this.requireWriteAccess();
    try {
      const parent = this.requireFolder(parentId);
      const cleanName = validateName(name);
      const targetPath = joinPath(parent.path, cleanName);
      await this.client.mkdir(targetPath);
      return this.toItem(targetPath, 'folder', parentId, cleanName);
    } catch (error) {
      mapOpenListError(error);
    }
  }

  async upload(parentId: string, name: string, body: ReadableStream, contentType: string | null): Promise<StorageItem> {
    this.requireWriteAccess();
    try {
      const parent = this.requireFolder(parentId);
      const cleanName = validateName(name);
      const targetPath = joinPath(parent.path, cleanName);
      await this.client.put(targetPath, body, contentType);
      return {
        ...this.toItem(targetPath, 'file', parentId, cleanName),
        contentType: contentType ?? guessContentType(cleanName),
      };
    } catch (error) {
      mapOpenListError(error);
    }
  }

  async rename(itemId: string, name: string): Promise<StorageItem> {
    this.requireWriteAccess();
    try {
      const identity = this.decodeItemId(itemId);
      if (itemId === this.rootId) {
        throw new HttpError(400, 'INVALID_STORAGE_OPERATION', 'Mount root cannot be renamed');
      }
      const cleanName = validateName(name);
      await this.client.rename(identity.path, cleanName);
      const parentPath = parentPathOf(identity.path);
      const targetPath = joinPath(parentPath, cleanName);
      return this.toItem(targetPath, identity.kind, this.parentIdOfPath(targetPath), cleanName);
    } catch (error) {
      mapOpenListError(error);
    }
  }

  async move(itemId: string, destinationId: string): Promise<StorageItem> {
    this.requireWriteAccess();
    try {
      const identity = this.decodeItemId(itemId);
      const destination = this.requireFolder(destinationId);
      if (itemId === this.rootId) {
        throw new HttpError(400, 'INVALID_STORAGE_OPERATION', 'Mount root cannot be moved');
      }
      if (
        identity.kind === 'folder'
        && (destination.path === identity.path || destination.path.startsWith(`${identity.path}/`))
      ) {
        throw new HttpError(409, 'INVALID_STORAGE_DESTINATION', 'Folder cannot be moved inside itself');
      }
      const srcDir = parentPathOf(identity.path);
      if (srcDir === destination.path) {
        throw new HttpError(409, 'INVALID_STORAGE_DESTINATION', 'Source and destination are the same');
      }
      const name = basenameOf(identity.path);
      await this.client.move(srcDir, destination.path, [name]);
      return this.toItem(joinPath(destination.path, name), identity.kind, destinationId, name);
    } catch (error) {
      mapOpenListError(error);
    }
  }

  async copy(itemId: string, destinationParentId: string): Promise<StorageItem> {
    this.requireWriteAccess();
    try {
      const identity = this.decodeItemId(itemId);
      const destination = this.requireFolder(destinationParentId);
      if (itemId === this.rootId) {
        throw new HttpError(400, 'INVALID_STORAGE_OPERATION', 'Mount root cannot be copied');
      }
      if (
        identity.kind === 'folder'
        && (destination.path === identity.path || destination.path.startsWith(`${identity.path}/`))
      ) {
        throw new HttpError(409, 'INVALID_STORAGE_DESTINATION', 'Folder cannot be copied inside itself');
      }
      const srcDir = parentPathOf(identity.path);
      const name = basenameOf(identity.path);
      await this.client.copy(srcDir, destination.path, [name]);
      return this.toItem(joinPath(destination.path, name), identity.kind, destinationParentId, name);
    } catch (error) {
      mapOpenListError(error);
    }
  }

  async remove(itemId: string): Promise<void> {
    this.requireWriteAccess();
    try {
      const identity = this.decodeItemId(itemId);
      if (itemId === this.rootId) {
        throw new HttpError(400, 'INVALID_STORAGE_OPERATION', 'Mount root cannot be deleted');
      }
      await this.client.remove(parentPathOf(identity.path), [basenameOf(identity.path)]);
    } catch (error) {
      mapOpenListError(error);
    }
  }

  private requireWriteAccess(): void {
    if (!this.client.hasAuthCredentials) {
      throw new HttpError(405, 'OPERATION_UNSUPPORTED', 'OpenList guest mount is read-only');
    }
  }

  private requireFolder(id: string): ItemIdentity {
    const identity = this.decodeItemId(id);
    if (identity.kind !== 'folder') {
      throw new HttpError(400, 'INVALID_STORAGE_PARENT', 'Storage parent must be a folder');
    }
    return identity;
  }

  private assertScopedPath(path: string): void {
    if (
      typeof path !== 'string'
      || !path.startsWith('/')
      || (path.length > 1 && path.endsWith('/'))
      || path.includes('//')
      || path.includes('\\')
      || CONTROL_CHARACTERS.test(path)
    ) {
      throw new HttpError(400, 'INVALID_ITEM_ID', 'Storage item path is invalid');
    }
    for (const segment of path.slice(1).split('/').filter(Boolean)) {
      if (segment === '.' || segment === '..') {
        throw new HttpError(400, 'INVALID_ITEM_ID', 'Storage item path is invalid');
      }
    }
    if (this.rootPath !== '/' && path !== this.rootPath && !path.startsWith(`${this.rootPath}/`)) {
      throw new HttpError(400, 'INVALID_ITEM_ID', 'Storage item is outside the mount root');
    }
  }

  private parentIdOfPath(path: string): string | null {
    if (path === this.rootPath) return null;
    const parent = parentPathOf(path);
    if (this.rootPath !== '/' && parent !== this.rootPath && !parent.startsWith(`${this.rootPath}/`)) {
      return this.rootId;
    }
    return this.itemId(parent, 'folder');
  }

  private syntheticRootItem(): StorageItem {
    return {
      id: this.rootId,
      parentId: null,
      name: this.mount.name,
      kind: 'folder',
      size: null,
      contentType: null,
      modifiedAt: this.mount.updatedAt,
      etag: null,
    };
  }

  private toItem(path: string, kind: 'file' | 'folder', parentId: string | null, name = basenameOf(path)): StorageItem {
    return {
      id: this.itemId(path, kind),
      parentId,
      name: path === this.rootPath ? this.mount.name : name,
      kind,
      size: kind === 'folder' ? null : 0,
      contentType: kind === 'folder' ? null : guessContentType(name),
      modifiedAt: null,
      etag: null,
    };
  }

  private toStorageItem(entry: OpenListObj, path: string, parentId: string | null): StorageItem {
    const kind = entry.is_dir ? 'folder' : 'file';
    const name = path === this.rootPath ? this.mount.name : entry.name;
    return {
      id: this.itemId(path, kind),
      parentId,
      name,
      kind,
      size: entry.is_dir ? null : (typeof entry.size === 'number' && Number.isFinite(entry.size) ? entry.size : null),
      contentType: entry.is_dir ? null : guessContentType(entry.name),
      modifiedAt: entry.modified ?? entry.created ?? null,
      etag: null,
    };
  }
}

export function createOpenListDriver(
  env: Env,
  mount: Mount,
  credentials: StorageCredentials | null,
  fetcher: typeof fetch = fetch,
): OpenListDriver {
  const config = mount.config as Record<string, unknown> | null;
  if (typeof config?.endpoint !== 'string' || !config.endpoint) {
    throw new HttpError(500, 'INVALID_MOUNT_CONFIGURATION', 'OpenList mount configuration is incomplete');
  }
  const client = new OpenListClient({
    env,
    mountId: mount.id,
    endpoint: config.endpoint,
    credentials,
    fetcher,
  });
  return new OpenListDriver(mount, client);
}
