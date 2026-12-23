/**
 * Same-origin JSON API client. Adds the CSRF header to state-changing requests.
 * The CSRF token is held in memory only (never persisted).
 */

export class ApiError extends Error {
  constructor(status, code, message, details = null) {
    super(message || code || 'Request failed');
    this.name = 'ApiError';
    this.status = status;
    this.code = code || 'internal';
    this.details = details;
  }
}

// A POST without an answer may have been carried out: saying that it failed would be a guess.
const NO_ANSWER = 'No answer from the server, so it is not known whether the change was saved. Reload the page and check before you try again.';
const READ_TIMEOUT_MS = 60_000;
const WRITE_TIMEOUT_MS = 210_000;

let csrfToken = null;
let onUnauthenticated = null;
let onForbidden = null;

export function setCsrfToken(token) {
  csrfToken = token || null;
}

export function setUnauthenticatedHandler(fn) {
  onUnauthenticated = fn;
}

export function setForbiddenHandler(fn) {
  onForbidden = fn;
}

async function request(method, path, { params, body, signal, timeoutMs } = {}) {
  const url = new URL(path, window.location.origin);
  if (url.origin !== window.location.origin || !url.pathname.startsWith('/api/')) {
    throw new ApiError(0, 'bad_request', 'Refusing a request outside the application API.');
  }
  if (params) {
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && v !== null && v !== '') url.searchParams.set(k, String(v));
    }
  }
  const mutating = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(method);
  const ms = typeof timeoutMs === 'number' && timeoutMs > 0 ? timeoutMs : (mutating ? WRITE_TIMEOUT_MS : READ_TIMEOUT_MS);
  let timedOut = false;
  let timer = null;
  let cleanupSignal = null;
  let requestSignal = signal;
  if (typeof AbortController !== 'undefined') {
    const timeoutAc = new AbortController();
    timer = setTimeout(() => {
      timedOut = true;
      timeoutAc.abort();
    }, ms);
    if (!signal) {
      requestSignal = timeoutAc.signal;
    } else if (
      typeof AbortSignal !== 'undefined'
      && typeof AbortSignal.any === 'function'
      && signal instanceof AbortSignal
      && timeoutAc.signal instanceof AbortSignal
    ) {
      requestSignal = AbortSignal.any([signal, timeoutAc.signal]);
    } else {
      const merged = new AbortController();
      const abortMerged = () => merged.abort();
      if (signal.aborted) {
        merged.abort();
      } else {
        signal.addEventListener('abort', abortMerged, { once: true });
        timeoutAc.signal.addEventListener('abort', abortMerged, { once: true });
        cleanupSignal = () => {
          if (typeof signal.removeEventListener === 'function') signal.removeEventListener('abort', abortMerged);
          if (typeof timeoutAc.signal.removeEventListener === 'function') timeoutAc.signal.removeEventListener('abort', abortMerged);
        };
      }
      requestSignal = merged.signal;
    }
  }
  const init = {
    method,
    credentials: 'same-origin',
    cache: 'no-store',
    signal: requestSignal,
    headers: { Accept: 'application/json' },
  };
  if (mutating) {
    init.headers['Content-Type'] = 'application/json';
    init.headers['X-CSRF-Token'] = csrfToken || '';
    init.body = JSON.stringify(body || {});
  }

  let res;
  let json = null;
  try {
    try {
      res = await fetch(url.toString(), init);
    } catch (err) {
      if (timedOut && !(signal && signal.aborted)) {
        throw new ApiError(0, 'network', mutating ? NO_ANSWER : 'The server did not answer in time.');
      }
      if (err && err.name === 'AbortError') throw err;
      throw new ApiError(0, 'network', mutating ? NO_ANSWER : 'The server could not be reached.');
    }

    try {
      json = await res.json();
    } catch (e) {
      if (timedOut && !(signal && signal.aborted)) {
        throw new ApiError(0, 'network', mutating ? NO_ANSWER : 'The server did not answer in time.');
      }
      json = null;
    }
  } finally {
    if (timer !== null) clearTimeout(timer);
    if (cleanupSignal) cleanupSignal();
  }

  if ([502, 503, 504].includes(res.status) && mutating && !(json && json.error)) throw new ApiError(res.status, 'network', NO_ANSWER);
  if (!res.ok) {
    const e = (json && json.error) || {};
    const error = new ApiError(res.status, e.code || (res.status === 429 ? 'rate_limited' : 'internal'), e.message || res.statusText, e.details || null);
    if (res.status === 401 && onUnauthenticated) onUnauthenticated(error);
    if (res.status === 403 && mutating && onForbidden) onForbidden(error);
    throw error;
  }
  if (!json || typeof json !== 'object') throw new ApiError(res.status, 'internal', 'Malformed response');
  if (mutating && typeof window !== 'undefined') {
    try {
      window.dispatchEvent(new CustomEvent('cp:api-write', { detail: { path: url.pathname, body: body || {}, data: json.data } }));
    } catch (e) { /* visual effects never break a request */ }
  }
  return { data: json.data, meta: json.meta || { warnings: [] } };
}

export const api = {
  get: (path, params, opts = {}) => request('GET', path, { params, signal: opts.signal, timeoutMs: opts.timeoutMs }),
  post: (path, body, opts = {}) => request('POST', path, { body, signal: opts.signal, timeoutMs: opts.timeoutMs }),
};

export function isAbort(err) {
  return err && err.name === 'AbortError';
}
