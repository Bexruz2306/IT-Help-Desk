import { createContext, useCallback, useContext, useEffect, useState } from 'react';

export const STATUS = { open: 'Ochiq', in_progress: 'Jarayonda', closed: 'Yopilgan', cancelled: 'Bekor qilingan' };
export const PRIORITY = { low: 'Past', medium: "O'rta", high: 'Yuqori', critical: 'Kritik' };
export const CATEGORY = { hardware: 'Qurilma', software: 'Dastur', network: 'Tarmoq', access: 'Kirish huquqi', other: 'Boshqa' };
export const RESULT = { success: 'Muvaffaqiyatli', failure: 'Xato', denied: 'Rad etildi', info: 'Info' };

export const fmt = (ms) => (ms ? new Date(ms).toLocaleString('uz-UZ', { dateStyle: 'medium', timeStyle: 'short' }) : '—');
export function ago(ms) {
  if (!ms) return '—';
  const s = Math.round((Date.now() - ms) / 1000);
  if (s < 60) return 'hozirgina';
  if (s < 3600) return `${Math.floor(s / 60)} daqiqa oldin`;
  if (s < 86400) return `${Math.floor(s / 3600)} soat oldin`;
  return `${Math.floor(s / 86400)} kun oldin`;
}
export const initials = (name = '?') => name.split(/\s+/).filter(Boolean).slice(0, 2).map((p) => p[0].toUpperCase()).join('');
export function device(ua = '') {
  const b = /Edg\//.test(ua) ? 'Edge' : /Chrome\//.test(ua) ? 'Chrome' : /Firefox\//.test(ua) ? 'Firefox' : /Safari\//.test(ua) ? 'Safari' : ua ? ua.split(/[ /]/)[0] : "Noma'lum";
  const os = /Windows/.test(ua) ? 'Windows' : /Android/.test(ua) ? 'Android' : /iPhone|iPad/.test(ua) ? 'iOS' : /Mac OS/.test(ua) ? 'macOS' : /Linux/.test(ua) ? 'Linux' : '';
  return os ? `${b} · ${os}` : b;
}

export const StatusBadge = ({ s }) => <span className={`badge b-${s}`}>{STATUS[s] || s}</span>;
export const PriorityBadge = ({ p }) => <span className={`badge plain p-${p}`}>{PRIORITY[p] || p}</span>;
export const ResultBadge = ({ r }) => <span className={`badge r-${r}`}>{RESULT[r] || r}</span>;

export function PasswordInput({ className = '', ...props }) {
  const [visible, setVisible] = useState(false);
  return (
    <div className="password-input-wrap">
      <input {...props} className={className} type={visible ? 'text' : 'password'} />
      <button
        type="button"
        className="password-visibility"
        aria-label={visible ? 'Parolni yashirish' : 'Parolni ko‘rsatish'}
        aria-pressed={visible}
        onClick={() => setVisible((v) => !v)}
      >
        <svg viewBox="0 0 24 24" aria-hidden="true">
          {visible ? (
            <>
              <path d="M3 3l18 18M10.6 10.6a2 2 0 0 0 2.8 2.8" />
              <path d="M9.9 5.2A11 11 0 0 1 12 5c6.4 0 10 7 10 7a13 13 0 0 1-3.1 3.8M6.6 6.6C3.7 8.2 2 12 2 12s3.6 7 10 7a10.5 10.5 0 0 0 4.1-.8" />
            </>
          ) : (
            <>
              <path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7-10-7-10-7Z" />
              <circle cx="12" cy="12" r="3" />
            </>
          )}
        </svg>
      </button>
    </div>
  );
}

export function Alert({ type = 'error', children }) {
  if (!children) return null;
  const icon = { error: '⛔', success: '✅', info: 'ℹ️', warning: '⚠️' }[type];
  return <div className={`alert ${type}`}><span>{icon}</span><div>{children}</div></div>;
}

export function ErrorAlert({ error }) {
  if (!error) return null;
  const list = error.body?.errors;
  return (
    <Alert type="error">
      {list?.length > 1 ? <><b>Iltimos, tuzating:</b><ul>{list.map((e) => <li key={e}>{e}</li>)}</ul></> : error.message}
    </Alert>
  );
}

export function Modal({ title, children, footer, onClose }) {
  useEffect(() => {
    const h = (e) => e.key === 'Escape' && onClose?.();
    window.addEventListener('keydown', h);
    return () => window.removeEventListener('keydown', h);
  }, [onClose]);
  return (
    <div className="modal-back" onMouseDown={(e) => e.target === e.currentTarget && onClose?.()}>
      <div className="modal" role="dialog" aria-modal="true">
        <header><h2>{title}</h2></header>
        <div className="body">{children}</div>
        {footer && <footer>{footer}</footer>}
      </div>
    </div>
  );
}

export function Loading() {
  return <div className="page-loading"><span className="spinner" /></div>;
}

export function PageHead({ title, sub, children }) {
  return (
    <div className="page-head">
      <div><h1>{title}</h1>{sub && <p>{sub}</p>}</div>
      {children && <div className="row">{children}</div>}
    </div>
  );
}

// Ma'lumot yuklash uchun kichik hook
export function useLoad(fn, deps = []) {
  const [state, setState] = useState({ data: null, error: null, loading: true });
  const reload = useCallback(() => {
    setState((s) => ({ ...s, loading: true }));
    return fn().then((data) => setState({ data, error: null, loading: false }), (error) => setState({ data: null, error, loading: false }));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  useEffect(() => { reload(); }, [reload]);
  return { ...state, reload };
}

// Toast xabarlar
const ToastCtx = createContext(() => {});
export function ToastProvider({ children }) {
  const [t, setT] = useState(null);
  const show = useCallback((msg, type = 'ok') => {
    setT({ msg, type, id: Date.now() });
  }, []);
  useEffect(() => {
    if (!t) return undefined;
    const id = setTimeout(() => setT(null), 3500);
    return () => clearTimeout(id);
  }, [t]);
  return (
    <ToastCtx.Provider value={show}>
      {children}
      {t && <div className={`toast ${t.type === 'error' ? 'error' : ''}`} key={t.id}>{t.msg}</div>}
    </ToastCtx.Provider>
  );
}
export const useToast = () => useContext(ToastCtx);

export function passwordScore(pw) {
  let s = 0;
  if (pw.length >= 10) s++;
  if (pw.length >= 14) s++;
  if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) s++;
  if (/\d/.test(pw)) s++;
  if (/[^A-Za-z0-9]/.test(pw)) s++;
  return Math.min(s, 4);
}

export function StrengthBar({ pw }) {
  const s = passwordScore(pw);
  const colors = ['#ef4444', '#f97316', '#eab308', '#22c55e', '#059669'];
  const labels = ['Juda kuchsiz', 'Kuchsiz', "O'rtacha", 'Yaxshi', 'Kuchli'];
  if (!pw) return <span className="hint">Kamida 10 belgi; keng tarqalgan parollar va ismingiz/emailingiz qabul qilinmaydi.</span>;
  return (
    <>
      <div className="strength"><i style={{ width: `${(s + 1) * 20}%`, background: colors[s] }} /></div>
      <span className="hint">{labels[s]} — yakuniy tekshiruv serverda.</span>
    </>
  );
}
