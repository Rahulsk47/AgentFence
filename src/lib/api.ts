import type { PublicUser } from '../shared/types';

const TOKEN_STORAGE_KEY = 'agentfence_session_v1';

export interface StoredSession {
  user: PublicUser;
  accessToken: string;
  refreshToken: string;
}

export function loadSession(): StoredSession | null {
  try {
    const raw = sessionStorage.getItem(TOKEN_STORAGE_KEY);
    if (!raw) return null;
    return JSON.parse(raw) as StoredSession;
  } catch {
    return null;
  }
}

export function saveSession(session: StoredSession | null): void {
  if (!session) {
    sessionStorage.removeItem(TOKEN_STORAGE_KEY);
  } else {
    sessionStorage.setItem(TOKEN_STORAGE_KEY, JSON.stringify(session));
  }
}

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

async function tryRefresh(session: StoredSession): Promise<StoredSession | null> {
  try {
    const resp = await fetch('/api/auth/refresh', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ refreshToken: session.refreshToken }),
    });
    if (!resp.ok) return null;
    const data = await resp.json();
    const next: StoredSession = {
      user: data.user,
      accessToken: data.accessToken,
      refreshToken: data.refreshToken || session.refreshToken,
    };
    saveSession(next);
    return next;
  } catch {
    return null;
  }
}

export async function apiFetch<T = any>(
  url: string,
  options: RequestInit = {}
): Promise<T> {
  let session = loadSession();
  const buildHeaders = (tok?: string): HeadersInit => ({
    'Content-Type': 'application/json',
    ...(options.headers || {}),
    ...(tok ? { Authorization: `Bearer ${tok}` } : {}),
  });

  let resp = await fetch(url, {
    ...options,
    headers: buildHeaders(session?.accessToken),
  });

  if (resp.status === 401 && session?.refreshToken && !url.includes('/api/auth/')) {
    const refreshed = await tryRefresh(session);
    if (refreshed) {
      session = refreshed;
      resp = await fetch(url, {
        ...options,
        headers: buildHeaders(refreshed.accessToken),
      });
    } else {
      saveSession(null);
      if (typeof window !== 'undefined') {
        window.dispatchEvent(new Event('agentfence:session-expired'));
      }
    }
  }

  const text = await resp.text();
  let json: any = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }

  if (!resp.ok) {
    throw new ApiError(
      json?.error || `Request failed with HTTP ${resp.status}`,
      resp.status
    );
  }
  return json as T;
}
