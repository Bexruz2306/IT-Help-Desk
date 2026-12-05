// API klient. Sessiya — HttpOnly cookie (JavaScript uni o'qiy olmaydi), shuning uchun token
// localStorage'da saqlanmaydi. Holatni o'zgartiruvchi har bir so'rovga CSRF token sarlavhasi qo'shiladi.

let csrfToken = null;
let onUnauthenticated = null;

export const setCsrf = (t) => { csrfToken = t; };
export const setUnauthenticatedHandler = (fn) => { onUnauthenticated = fn; };

export class ApiError extends Error {
  constructor(status, body) {
    super(body?.message || 'Xatolik yuz berdi');
    this.status = status;
    this.body = body || {};
    this.code = this.body.error;
  }
}

async function refreshCsrf() {
  const r = await fetch('/api/auth/me', { credentials: 'same-origin' });
  const d = await r.json().catch(() => ({}));
  csrfToken = d.csrf || null;
}

export async function api(path, { method = 'GET', body } = {}) {
  const opts = { method, credentials: 'same-origin', headers: { Accept: 'application/json' } };
  if (method !== 'GET') {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body ?? {});
    if (!csrfToken) await refreshCsrf();
    opts.headers['X-CSRF-Token'] = csrfToken || '';
  }
  let res = await fetch(`/api${path}`, opts);
  if (res.status === 403 && method !== 'GET') {
    // Sessiya yangilangan bo'lsa (masalan, boshqa tabda kirilgan) — token qayta olinib bir marta takrorlanadi
    const b = await res.clone().json().catch(() => ({}));
    if (b.error === 'csrf') {
      await refreshCsrf();
      opts.headers['X-CSRF-Token'] = csrfToken || '';
      res = await fetch(`/api${path}`, opts);
    }
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    if (res.status === 401 && data.error === 'unauthenticated' && onUnauthenticated) onUnauthenticated(data);
    throw new ApiError(res.status, data);
  }
  return data;
}

export const get = (p) => api(p);
export const post = (p, body) => api(p, { method: 'POST', body });
export const patch = (p, body) => api(p, { method: 'PATCH', body });
export const del = (p) => api(p, { method: 'DELETE' });
