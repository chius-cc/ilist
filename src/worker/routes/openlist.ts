import { verifyPasswordDetailed } from '../auth';
import {
  assertAuthAllowedAll,
  assertGlobalAuthWindowAllowed,
  clearAuthFailureContexts,
  clearGlobalAuthFailures,
  recordAuthFailures,
  recordGlobalAuthFailure,
  releaseAuthReservationsSafely,
  type AuthRateLimitPolicy,
} from '../auth-rate-limit';
import { deleteAuthRateLimitsBefore } from '../db/rate-limits';
import { createDriver } from '../drivers/registry';
import {
  LARGE_UPLOAD_THRESHOLD_BYTES,
  type StorageDriver,
  type StorageItem,
} from '../drivers/types';
import { validateEntryName } from '../entry-domain';
import { requireExternalCapability } from '../external-entries';
import { encodeExternalId } from '../external-identity';
import { HttpError, json, readJson } from '../http';
import { listMounts, touchMountUpdatedAt } from '../mounts';
import { issueOpenListToken, signFileDownload, verifyOpenListToken } from '../openlist-auth';
import type { RouteRequestOptions } from './auth';
import { isRecord } from '../shared/encoding';
import { checkIncomingOpenListLoop } from '../shared/openlist-loop';
import type { Env, Mount, MountDriverType } from '../types';

const MAX_LIST_PAGES = 100;
const RETIRED_DRIVERS = new Set<MountDriverType>(['pikpak', 'native-r2']);
const CONTROL_CHARACTERS = /[\u0000-\u001f\u007f]/;
const DEFAULT_TIMESTAMP = '1970-01-01T00:00:00.000Z';

const VIDEO_EXTENSIONS = new Set(['mp4', 'mkv', 'webm', 'avi', 'mov', 'flv', 'm4v', 'ts']);
const AUDIO_EXTENSIONS = new Set(['mp3', 'flac', 'wav', 'ogg', 'm4a', 'aac', 'opus']);
const TEXT_EXTENSIONS = new Set([
  'txt', 'md', 'json', 'js', 'ts', 'css', 'html', 'xml', 'yml', 'yaml', 'log', 'csv', 'sh', 'py', 'go', 'rs', 'sql', 'ini', 'toml',
]);
const IMAGE_EXTENSIONS = new Set(['jpg', 'jpeg', 'png', 'gif', 'webp', 'avif', 'svg', 'bmp', 'ico']);

interface OpenListObjResp {
  name: string;
  size: number;
  is_dir: boolean;
  modified: string;
  created: string;
  sign: string;
  thumb: string;
  type: number;
  hashinfo: string;
}

function olOk(data: unknown = null, message = 'success'): Response {
  return json(
    { code: 200, message, data },
    { status: 200, headers: { 'cache-control': 'private, no-store' } },
  );
}

// OpenList's alist_v3 driver treats HTTP >= 400 as a hard failure and only triggers
// automatic re-login when HTTP 200 carries a JSON code of 401 or 403.
function olError(code: number, message: string): Response {
  return json(
    { code, message, data: null },
    { status: 200, headers: { 'cache-control': 'private, no-store' } },
  );
}

function openListFileType(name: string, isDir: boolean): number {
  if (isDir) return 1;
  const dot = name.lastIndexOf('.');
  if (dot === -1 || dot === name.length - 1) return 0;
  const ext = name.slice(dot + 1).toLowerCase();
  if (VIDEO_EXTENSIONS.has(ext)) return 2;
  if (AUDIO_EXTENSIONS.has(ext)) return 3;
  if (TEXT_EXTENSIONS.has(ext)) return 4;
  if (IMAGE_EXTENSIONS.has(ext)) return 5;
  return 0;
}

function isoTimestamp(value: string | null | undefined, fallback = DEFAULT_TIMESTAMP): string {
  if (!value) return fallback;
  const ms = Date.parse(value);
  return Number.isFinite(ms) ? new Date(ms).toISOString() : fallback;
}

function toObjResp(item: StorageItem, fallbackTimestamp: string): OpenListObjResp {
  const isDir = item.kind === 'folder';
  const modified = isoTimestamp(item.modifiedAt, fallbackTimestamp);
  return {
    name: item.name,
    size: isDir ? 0 : (item.size ?? 0),
    is_dir: isDir,
    modified,
    created: modified,
    sign: '',
    thumb: '',
    type: openListFileType(item.name, isDir),
    hashinfo: 'null',
  };
}

function normalizeOpenListPath(raw: unknown): string {
  if (raw === undefined || raw === null || raw === '') return '/';
  if (typeof raw !== 'string' || CONTROL_CHARACTERS.test(raw) || raw.includes('\\')) {
    throw new HttpError(400, 'INVALID_PATH', 'Path is invalid');
  }
  const withLeading = raw.startsWith('/') ? raw : `/${raw}`;
  const rawSegments = withLeading.split('/').filter(Boolean);
  for (const segment of rawSegments) {
    if (segment === '.' || segment === '..') {
      throw new HttpError(400, 'INVALID_PATH', 'Path is invalid');
    }
  }
  return rawSegments.length === 0 ? '/' : `/${rawSegments.join('/')}`;
}

function splitParentAndName(virtualPath: unknown): { parentPath: string; name: string } {
  const normalized = normalizeOpenListPath(virtualPath);
  if (normalized === '/') {
    throw new HttpError(400, 'INVALID_PATH', 'Root path has no parent');
  }
  const slash = normalized.lastIndexOf('/');
  const parentPath = slash <= 0 ? '/' : normalized.slice(0, slash);
  const name = normalized.slice(slash + 1);
  return { parentPath, name };
}

async function listAllItems(driver: StorageDriver, parentId: string): Promise<StorageItem[]> {
  const items: StorageItem[] = [];
  let cursor: string | undefined;
  for (let page = 0; page < MAX_LIST_PAGES; page += 1) {
    const result = await driver.list(parentId, cursor);
    items.push(...result.items);
    if (!result.nextCursor) return items;
    cursor = result.nextCursor;
  }
  throw new HttpError(502, 'PROVIDER_PAGINATION_LIMIT', 'Storage provider returned too many pages');
}

async function resolveOpenListVirtualItem(
  env: Env,
  virtualPath: string,
  admin: boolean,
): Promise<{ mount: Mount; driver: StorageDriver; item: StorageItem }> {
  const normalized = normalizeOpenListPath(virtualPath);
  const segments = normalized.slice(1).split('/').filter(Boolean);
  if (segments.length === 0) {
    throw new HttpError(400, 'INVALID_PATH', 'Path must specify a mount');
  }

  const mountSegment = segments[0]!;
  const mounts = await listMounts(env.DB);
  const visible = mounts.filter((candidate) => !RETIRED_DRIVERS.has(candidate.driverType) && (admin || candidate.isPublic));
  const mount = visible.find((candidate) => candidate.mountPath.slice(1) === mountSegment);
  if (!mount) {
    throw new HttpError(404, 'ENTRY_NOT_FOUND', 'Entry not found');
  }
  if (!mount.enabled) {
    throw new HttpError(403, 'MOUNT_DISABLED', 'Mount is disabled');
  }

  const driver = await createDriver(env, mount);
  const relativeSegments = segments.slice(1);
  if (relativeSegments.length === 0) {
    const rootItem = await driver.stat(driver.rootId);
    return { mount, driver, item: rootItem };
  }

  if (driver.resolvePath) {
    const chain = await driver.resolvePath(relativeSegments);
    const current = chain[chain.length - 1];
    if (!current) throw new HttpError(404, 'ENTRY_NOT_FOUND', 'Entry not found');
    return { mount, driver, item: current };
  }

  let current = await driver.stat(driver.rootId);
  for (let index = 0; index < relativeSegments.length; index += 1) {
    const segment = relativeSegments[index]!;
    const isLast = index === relativeSegments.length - 1;
    const children = await listAllItems(driver, current.id);
    const match = children.find((child) => child.name === segment && (isLast || child.kind === 'folder'));
    if (!match) {
      throw new HttpError(404, 'ENTRY_NOT_FOUND', 'Entry not found');
    }
    current = match;
  }
  return { mount, driver, item: current };
}

function paginateItems<T>(items: readonly T[], rawPage: unknown, rawPerPage: unknown): { total: number; content: T[] } {
  const page = typeof rawPage === 'number' && Number.isInteger(rawPage) && rawPage > 0 ? rawPage : 1;
  const perPage = typeof rawPerPage === 'number' && Number.isInteger(rawPerPage) && rawPerPage > 0 ? rawPerPage : 0;
  const total = items.length;
  if (perPage === 0) {
    return { total, content: [...items] };
  }
  const start = (page - 1) * perPage;
  if (start >= total) {
    return { total, content: [] };
  }
  return { total, content: items.slice(start, start + perPage) };
}

function validateNameList(raw: unknown): string[] {
  if (!Array.isArray(raw) || raw.length === 0 || raw.some((item) => typeof item !== 'string')) {
    throw new HttpError(400, 'INVALID_REQUEST', 'names must be a non-empty string array');
  }
  return raw.map((name) => validateEntryName(name));
}

function publicOrigin(env: Env, request: Request): string {
  try {
    return new URL(env.PUBLIC_ORIGIN || request.url).origin;
  } catch {
    return new URL(request.url).origin;
  }
}

async function handleOpenListLogin(
  request: Request,
  env: Env,
  options: RouteRequestOptions,
): Promise<Response> {
  const body = await readJson<unknown>(request);
  if (!isRecord(body) || typeof body.username !== 'string') {
    return olError(400, 'Invalid request body');
  }
  const username = body.username;
  const password = typeof body.password === 'string' ? body.password : '';
  const expectedUsername = env.ADMIN_USERNAME || 'admin';

  const policy: AuthRateLimitPolicy = {
    maxFailures: 5,
    windowSeconds: 60,
    now: options.passwordAuthentication?.now,
    clientIp: options.passwordAuthentication?.clientIp,
  };
  const globalLimit = await assertGlobalAuthWindowAllowed(env, 'admin-login-global', {
    maxFailures: 30,
    windowSeconds: 300,
    now: options.passwordAuthentication?.now,
  });
  const rateLimits = await assertAuthAllowedAll(env, request, [
    { scope: 'admin-login-ip', subject: 'all-usernames', policy },
    { scope: 'admin-login', subject: username, policy },
  ]);

  let reservationFinalized = false;
  try {
    const verification = options.passwordAuthentication?.verifyPasswordDetailed
      ? await options.passwordAuthentication.verifyPasswordDetailed(password, env.ADMIN_PASSWORD_HASH)
      : options.passwordAuthentication?.verifyPassword
        ? {
            valid: await options.passwordAuthentication.verifyPassword(password, env.ADMIN_PASSWORD_HASH),
            needsUpgrade: false,
          }
        : await verifyPasswordDetailed(password, env.ADMIN_PASSWORD_HASH);

    if (username !== expectedUsername || !verification.valid) {
      await recordAuthFailures(rateLimits);
      await recordGlobalAuthFailure(globalLimit);
      reservationFinalized = true;
      return olError(401, 'Invalid username or password');
    }

    if (!await clearAuthFailureContexts(rateLimits)) {
      return olError(429, 'Too many authentication attempts');
    }
    await clearGlobalAuthFailures(globalLimit);
    reservationFinalized = true;

    const now = Math.floor(options.passwordAuthentication?.now?.() ?? Date.now() / 1000);
    await deleteAuthRateLimitsBefore(env.DB, now - 24 * 60 * 60, 100);
    const token = await issueOpenListToken(env, expectedUsername, now);
    return olOk({ token });
  } catch (error) {
    if (!reservationFinalized) await releaseAuthReservationsSafely(rateLimits);
    if (error instanceof HttpError) {
      return olError(error.status, error.message);
    }
    throw error;
  }
}

async function requireAuthIdentity(
  request: Request,
  env: Env,
): Promise<{ admin: boolean; username: string } | Response> {
  const auth = await verifyOpenListToken(env, request.headers.get('authorization'));
  if (auth.kind === 'invalid') {
    return olError(401, 'Invalid or expired token');
  }
  return {
    admin: auth.kind === 'admin',
    username: auth.kind === 'admin' ? auth.username : 'guest',
  };
}

async function handleFsMutation(
  request: Request,
  env: Env,
  pathname: string,
): Promise<Response> {
  const identity = await requireAuthIdentity(request, env);
  if (identity instanceof Response) return identity;
  if (!identity.admin) {
    return olError(403, 'Permission denied');
  }

  if (pathname === '/api/fs/mkdir') {
    const body = await readJson<unknown>(request);
    if (!isRecord(body)) throw new HttpError(400, 'INVALID_REQUEST', 'Invalid request body');
    const { parentPath, name } = splitParentAndName(body.path);
    if (parentPath === '/') {
      return olError(403, 'Cannot create folders directly under virtual root');
    }
    const { mount, driver, item: parent } = await resolveOpenListVirtualItem(env, parentPath, true);
    if (parent.kind !== 'folder') throw new HttpError(400, 'NOT_A_FOLDER', 'Parent is not a folder');
    requireExternalCapability(driver, 'createFolder');
    await driver.createFolder(parent.id, validateEntryName(name));
    await touchMountUpdatedAt(env.DB, mount.id).catch(() => undefined);
    return olOk(null);
  }

  if (pathname === '/api/fs/rename') {
    const body = await readJson<unknown>(request);
    if (!isRecord(body) || typeof body.name !== 'string') {
      throw new HttpError(400, 'INVALID_REQUEST', 'Invalid request body');
    }
    const targetPath = normalizeOpenListPath(body.path);
    const { parentPath } = splitParentAndName(targetPath);
    if (parentPath === '/') {
      return olError(403, 'Mount root cannot be renamed');
    }
    const { mount, driver, item } = await resolveOpenListVirtualItem(env, targetPath, true);
    requireExternalCapability(driver, 'rename');
    await driver.rename(item.id, validateEntryName(body.name));
    await touchMountUpdatedAt(env.DB, mount.id).catch(() => undefined);
    return olOk(null);
  }

  if (pathname === '/api/fs/move' || pathname === '/api/fs/copy') {
    const isCopy = pathname === '/api/fs/copy';
    const body = await readJson<unknown>(request);
    if (!isRecord(body)) throw new HttpError(400, 'INVALID_REQUEST', 'Invalid request body');
    const srcDir = normalizeOpenListPath(body.src_dir);
    const dstDir = normalizeOpenListPath(body.dst_dir);
    if (srcDir === '/' || dstDir === '/') {
      return olError(400, 'Virtual root cannot be used in move or copy');
    }
    const names = validateNameList(body.names);
    const [source, destination] = await Promise.all([
      resolveOpenListVirtualItem(env, srcDir, true),
      resolveOpenListVirtualItem(env, dstDir, true),
    ]);
    if (source.mount.id !== destination.mount.id) {
      return olError(400, isCopy ? 'Cross-mount copy is not supported' : 'Cross-mount move is not supported');
    }
    if (source.item.kind !== 'folder' || destination.item.kind !== 'folder') {
      throw new HttpError(400, 'NOT_A_FOLDER', 'Source and destination directories must be folders');
    }
    requireExternalCapability(source.driver, isCopy ? 'copy' : 'move');

    const children = await listAllItems(source.driver, source.item.id);
    const byName = new Map(children.map((child) => [child.name, child]));
    for (const name of names) {
      const child = byName.get(name);
      if (!child) throw new HttpError(404, 'ENTRY_NOT_FOUND', 'Entry not found');
      if (isCopy) {
        if (child.kind === 'folder' && !['s3', 'dropbox', 'openlist'].includes(source.mount.driverType)) {
          throw new HttpError(405, 'OPERATION_UNSUPPORTED', 'Folder copy is not supported for this storage');
        }
        await source.driver.copy(child.id, destination.item.id);
      } else {
        await source.driver.move(child.id, destination.item.id);
      }
    }
    await touchMountUpdatedAt(env.DB, source.mount.id).catch(() => undefined);
    return olOk(null);
  }

  if (pathname === '/api/fs/remove') {
    const body = await readJson<unknown>(request);
    if (!isRecord(body)) throw new HttpError(400, 'INVALID_REQUEST', 'Invalid request body');
    const dirPath = normalizeOpenListPath(body.dir);
    if (dirPath === '/') {
      return olError(403, 'Mount root cannot be deleted');
    }
    const names = validateNameList(body.names);
    const { mount, driver, item: dir } = await resolveOpenListVirtualItem(env, dirPath, true);
    if (dir.kind !== 'folder') throw new HttpError(400, 'NOT_A_FOLDER', 'Directory is not a folder');
    requireExternalCapability(driver, 'delete');

    const children = await listAllItems(driver, dir.id);
    const byName = new Map(children.map((child) => [child.name, child]));
    for (const name of names) {
      const child = byName.get(name);
      if (!child) throw new HttpError(404, 'ENTRY_NOT_FOUND', 'Entry not found');
      await driver.remove(child.id);
    }
    await touchMountUpdatedAt(env.DB, mount.id).catch(() => undefined);
    return olOk(null);
  }

  // PUT /api/fs/put
  const rawFilePath = request.headers.get('file-path');
  if (!rawFilePath) {
    return olError(400, 'Missing File-Path header');
  }
  let decodedFilePath: string;
  try {
    decodedFilePath = decodeURIComponent(rawFilePath);
  } catch {
    return olError(400, 'Invalid File-Path header');
  }
  const { parentPath, name } = splitParentAndName(decodedFilePath);
  if (parentPath === '/') {
    return olError(403, 'Cannot upload directly to virtual root');
  }
  const { mount, driver, item: parent } = await resolveOpenListVirtualItem(env, parentPath, true);
  if (parent.kind !== 'folder') throw new HttpError(400, 'NOT_A_FOLDER', 'Target parent is not a folder');
  requireExternalCapability(driver, 'upload');

  const contentLength = request.headers.get('content-length');
  const declaredSize = contentLength && /^(0|[1-9][0-9]*)$/.test(contentLength) ? Number(contentLength) : null;
  if (
    declaredSize !== null
    && declaredSize >= LARGE_UPLOAD_THRESHOLD_BYTES
    && !driver.capabilities.has('multipartUpload')
  ) {
    return olError(400, 'File exceeds single-request upload limit');
  }

  const body = request.body ?? new ReadableStream({ start(controller) { controller.close(); } });
  await driver.upload(parent.id, validateEntryName(name), body, request.headers.get('content-type'));
  await touchMountUpdatedAt(env.DB, mount.id).catch(() => undefined);
  return olOk(null);
}

export async function handleOpenListRoutes(
  request: Request,
  env: Env,
  url: URL,
  options: RouteRequestOptions = {},
  _ctx?: ExecutionContext,
): Promise<Response | null> {
  const { pathname } = url;
  const method = request.method.toUpperCase();

  try {
    if (pathname === '/api/auth/login' && method === 'POST') {
      return await handleOpenListLogin(request, env, options);
    }

    if (pathname === '/api/me' && method === 'GET') {
      const identity = await requireAuthIdentity(request, env);
      if (identity instanceof Response) return identity;
      if (identity.admin) {
        return olOk({
          id: 1,
          username: identity.username,
          password: '',
          base_path: '/',
          role: 2,
          disabled: false,
          permission: 0xffff,
          sso_id: '',
          otp: false,
        });
      }
      return olOk({
        id: 2,
        username: 'guest',
        password: '',
        base_path: '/',
        role: 1,
        disabled: false,
        permission: 0,
        sso_id: '',
        otp: false,
      });
    }

    if (pathname === '/api/public/settings' && (method === 'GET' || method === 'POST')) {
      return olOk({
        allow_mounted: 'true',
        site_title: 'iList',
        version: 'ilist',
      });
    }

    const isFsRead = (pathname === '/api/fs/list' || pathname === '/api/fs/get') && method === 'POST';
    const isFsWrite = (
      (pathname === '/api/fs/mkdir'
        || pathname === '/api/fs/rename'
        || pathname === '/api/fs/move'
        || pathname === '/api/fs/copy'
        || pathname === '/api/fs/remove') && method === 'POST'
    ) || (pathname === '/api/fs/put' && method === 'PUT');

    if (!isFsRead && !isFsWrite) {
      return null;
    }

    if (checkIncomingOpenListLoop(request, env)) {
      return olError(508, 'Mount loop detected');
    }

    if (isFsWrite) {
      return await handleFsMutation(request, env, pathname);
    }

    const identity = await requireAuthIdentity(request, env);
    if (identity instanceof Response) return identity;

    if (pathname === '/api/fs/list') {
      const body = await readJson<unknown>(request);
      if (!isRecord(body)) throw new HttpError(400, 'INVALID_REQUEST', 'Invalid request body');
      const targetPath = normalizeOpenListPath(body.path);

      if (targetPath === '/') {
        const mounts = await listMounts(env.DB);
        const visibleMounts = mounts.filter(
          (mount) => mount.enabled && !RETIRED_DRIVERS.has(mount.driverType) && (identity.admin || mount.isPublic),
        );
        const mapped: OpenListObjResp[] = visibleMounts.map((mount) => ({
          // OpenList joins directory paths using item.name, so root entries must use mountPath segment.
          name: mount.mountPath.slice(1),
          size: 0,
          is_dir: true,
          modified: isoTimestamp(mount.updatedAt),
          created: isoTimestamp(mount.createdAt),
          sign: '',
          thumb: '',
          type: 1,
          hashinfo: 'null',
        }));
        const paged = paginateItems(mapped, body.page, body.per_page);
        return olOk({
          content: paged.content,
          total: paged.total,
          readme: '',
          write: identity.admin,
          provider: 'ilist',
        });
      }

      const { mount, driver, item } = await resolveOpenListVirtualItem(env, targetPath, identity.admin);
      if (item.kind !== 'folder') {
        return olError(400, 'Path is not a folder');
      }
      const allItems = await listAllItems(driver, item.id);
      const mapped = allItems.map((child) => toObjResp(child, isoTimestamp(mount.updatedAt)));
      const paged = paginateItems(mapped, body.page, body.per_page);
      return olOk({
        content: paged.content,
        total: paged.total,
        readme: '',
        write: identity.admin && driver.capabilities.has('upload'),
        provider: mount.provider,
      });
    }

    // POST /api/fs/get
    const body = await readJson<unknown>(request);
    if (!isRecord(body)) throw new HttpError(400, 'INVALID_REQUEST', 'Invalid request body');
    const targetPath = normalizeOpenListPath(body.path);
    if (targetPath === '/') {
      return olOk({
        name: 'root',
        size: 0,
        is_dir: true,
        modified: DEFAULT_TIMESTAMP,
        created: DEFAULT_TIMESTAMP,
        sign: '',
        thumb: '',
        type: 1,
        hashinfo: 'null',
        raw_url: '',
        readme: '',
        provider: 'ilist',
        related: [],
      });
    }

    const { mount, driver, item } = await resolveOpenListVirtualItem(env, targetPath, identity.admin);
    let rawUrl = '';
    if (item.kind === 'file') {
      requireExternalCapability(driver, 'download');
      const externalId = encodeExternalId(mount.id, item.id);
      const origin = publicOrigin(env, request);
      const baseUrl = `${origin}/file/${encodeURIComponent(externalId)}/${encodeURIComponent(item.name)}`;
      if (mount.isPublic) {
        rawUrl = baseUrl;
      } else {
        const dlSign = await signFileDownload(env, externalId, mount.updatedAt);
        rawUrl = `${baseUrl}?dl_sign=${encodeURIComponent(dlSign)}`;
      }
    }

    return olOk({
      ...toObjResp(item, isoTimestamp(mount.updatedAt)),
      raw_url: rawUrl,
      readme: '',
      provider: mount.provider,
      related: [],
    });
  } catch (error) {
    if (error instanceof HttpError) {
      return olError(error.status, error.message);
    }
    throw error;
  }
}
