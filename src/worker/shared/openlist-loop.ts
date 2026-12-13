import type { Env } from '../types';

export const OPENLIST_HOP_HEADER = 'x-ilist-hop';
export const OPENLIST_TRACE_HEADER = 'x-ilist-trace';
export const MAX_OPENLIST_HOPS = 3;

export function normalizedOrigin(value: string | undefined): string | null {
  if (!value) return null;
  try {
    const parsed = new URL(value);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    return parsed.origin.toLowerCase();
  } catch {
    return null;
  }
}

export function checkIncomingOpenListLoop(request: Request, env: Env): boolean {
  const rawHop = request.headers.get(OPENLIST_HOP_HEADER);
  if (rawHop !== null) {
    const parsedHop = Number.parseInt(rawHop.trim(), 10);
    if (Number.isFinite(parsedHop) && parsedHop >= MAX_OPENLIST_HOPS) {
      return true;
    }
  }

  const selfOrigin = normalizedOrigin(env.PUBLIC_ORIGIN);
  if (!selfOrigin) return false;

  const rawTrace = request.headers.get(OPENLIST_TRACE_HEADER);
  if (!rawTrace) return false;

  for (const part of rawTrace.split(',')) {
    const origin = normalizedOrigin(part.trim());
    if (origin && origin === selfOrigin) {
      return true;
    }
  }
  return false;
}

export function outgoingLoopHeaders(env: Env): Record<string, string> {
  const selfOrigin = normalizedOrigin(env.PUBLIC_ORIGIN);
  return {
    [OPENLIST_HOP_HEADER]: '1',
    ...(selfOrigin ? { [OPENLIST_TRACE_HEADER]: selfOrigin } : {}),
  };
}
