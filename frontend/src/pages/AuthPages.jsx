import { useEffect, useState } from 'react';
import { Link, Navigate, useNavigate, useSearchParams } from 'react-router-dom';
import { get, post } from '../api';
import { useAuth } from '../auth';
import { Alert, ErrorAlert, StrengthBar } from '../ui';

const GOOGLE_ERRORS = {
  state_mismatch: "Xavfsizlik tekshiruvi (state) muvaffaqiyatsiz. Qaytadan urinib ko'ring.",
  flow_expired: "Google orqali kirish muddati o'tdi. Qaytadan urinib ko'ring.",
  google_disabled: "Google orqali kirish sozlanmagan (.env da GOOGLE_CLIENT_ID yo'q).",
  google_error: 'Google kirishni bekor qildi.',
  token_exchange: "Google bilan bog'lanishda xatolik.",
  blocked: 'Akkaunt administrator tomonidan bloklangan.',
  google_already_linked: "Bu Google akkaunt boshqa foydalanuvchiga bog'langan.",
  email_linked_to_other_google: "Bu email boshqa Google akkauntiga bog'langan.",
  link_session_changed: "Sessiya o'zgardi. Qaytadan urinib ko'ring.",
};
const googleError = (code) => (code ? GOOGLE_ERRORS[code] || (code.startsWith('id_token') ? "Google'dan kelgan token tekshiruvdan o'tmadi." : 'Google orqali kirishda xatolik.') : null);

function GoogleIcon() {
  return (
    <svg width="18" height="18" viewBox="0 0 48 48" aria-hidden="true">
      <path fill="#FFC107" d="M43.6 20.5H42V20H24v8h11.3C33.7 32.7 29.2 36 24 36c-6.6 0-12-5.4-12-12s5.4-12 12-12c3.1 0 5.8 1.2 7.9 3.1l5.7-5.7C34 6.1 29.3 4 24 4 12.9 4 4 12.9 4 24s8.9 20 20 20 20-8.9 20-20c0-1.3-.1-2.4-.4-3.5z" />
      <path fill="#FF3D00" d="M6.3 14.7l6.6 4.8C14.7 15.1 19 12 24 12c3.1 0 5.8 1.2 7.9 3.1l5.7-5.7C34 6.1 29.3 4 24 4 16.3 4 9.7 8.3 6.3 14.7z" />
      <path fill="#4CAF50" d="M24 44c5.2 0 9.9-2 13.4-5.2l-6.2-5.2C29.2 35.1 26.7 36 24 36c-5.2 0-9.6-3.3-11.3-7.9l-6.5 5C9.5 39.6 16.2 44 24 44z" />
      <path fill="#1976D2" d="M43.6 20.5H42V20H24v8h11.3c-.8 2.2-2.2 4.2-4.1 5.6l6.2 5.2C37 39.2 44 34 44 24c0-1.3-.1-2.4-.4-3.5z" />
    </svg>
  );
}

function Hero() {
  return (
    <aside className="auth-hero">
      <div className="brand"><img src="/favicon.svg" alt="" /> IT Help Desk</div>
      <div>
        <h1>Muammolarni tez hal qiling — xavfsiz.</h1>
        <p>Tiket oching, holatini kuzating va texniklar bilan bitta joyda ishlang. Har bir amal audit jurnaliga yoziladi.</p>
        <div className="features">
          <div className="feature"><div className="ico">🔐</div><div><b>Ikki bosqichli himoya</b><span>TOTP ilova + zaxira kodlar</span></div></div>
          <div className="feature"><div className="ico">🛡️</div><div><b>Rollar va ruxsatlar</b><span>RBAC + ABAC: har kim faqat o'z ishini ko'radi</span></div></div>
          <div className="feature"><div className="ico">📜</div><div><b>O'zgarmas audit jurnali</b><span>Hash-zanjir bilan himoyalangan</span></div></div>
        </div>
      </div>
      <small style={{ color: '#94a3b8' }}>© {new Date().getFullYear()} IT Help Desk · Foydalanishni boshqarish, 16-variant</small>
    </aside>
  );
}

export function LoginPage() {
  const { user, loading, googleEnabled, refresh } = useAuth();
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const [tab, setTab] = useState(params.get('tab') === 'register' ? 'register' : 'login');
  const next = params.get('next') || '';

  if (loading) return null;
  if (user) return <Navigate to="/dashboard" replace />;

  return (
    <div className="auth-page">
      <Hero />
      <main className="auth-panel">
        <div className="auth-card">
          <div className="tabs" role="tablist">
            <button role="tab" className={tab === 'login' ? 'active' : ''} onClick={() => setTab('login')}>Kirish</button>
            <button role="tab" className={tab === 'register' ? 'active' : ''} onClick={() => setTab('register')}>Ro'yxatdan o'tish</button>
          </div>
          {params.get('expired') && <Alert type="warning">Sessiya muddati tugadi. Iltimos, qaytadan kiring.</Alert>}
          <Alert type="error">{googleError(params.get('error'))}</Alert>
          {tab === 'login'
            ? <LoginForm next={next} onDone={async (r) => { await refresh(); navigate(r.status === '2fa' ? '/login/2fa' : r.redirect, { replace: true }); }} switchTab={() => setTab('register')} />
            : <RegisterForm switchTab={() => setTab('login')} />}
          <div className="divider">yoki</div>
          {googleEnabled
           ? <a className="btn google block" href={https://api.77-216-186-171.sslip.io/api/auth/google?next=${encodeURIComponent(next)}}><GoogleIcon /> Google orqali davom etish</a>            : <button className="btn google block" disabled title="Google OAuth .env da sozlanmagan"><GoogleIcon /> Google orqali (sozlanmagan)</button>}
          <p className="muted small" style={{ textAlign: 'center', marginBottom: 0 }}><a href="/privacy.html">Maxfiylik siyosati</a></p>
        </div>
      </main>
    </div>
  );
}

function LoginForm({ next, onDone, switchTab }) {
  const [form, setForm] = useState({ email: '', password: '' });
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const submit = async (e) => {
    e.preventDefault();
    setBusy(true); setError(null);
    try { onDone(await post('/auth/login', { ...form, next })); } catch (err) { setError(err); } finally { setBusy(false); }
  };
  return (
    <form onSubmit={submit}>
      <h2>Xush kelibsiz 👋</h2>
      <p className="sub">Hisobingizga kiring yoki <a href="#" onClick={(e) => { e.preventDefault(); switchTab(); }}>yangi hisob oching</a>.</p>
      <ErrorAlert error={error} />
      <div className="field"><label htmlFor="email">Email</label>
        <input id="email" type="email" autoComplete="username" required value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} placeholder="siz@kompaniya.uz" /></div>
      <div className="field">
        <div className="row between"><label htmlFor="password">Parol</label><Link className="small" to="/forgot-password">Parolni unutdingizmi?</Link></div>
        <input id="password" type="password" autoComplete="current-password" required value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} placeholder="••••••••••" /></div>
      <button className="btn block" disabled={busy}>{busy ? <span className="spinner" style={{ width: 16, height: 16, borderWidth: 2 }} /> : 'Kirish'}</button>
    </form>
  );
}

function RegisterForm({ switchTab }) {
  const [form, setForm] = useState({ displayName: '', email: '', password: '', password2: '' });
  const [error, setError] = useState(null);
  const [done, setDone] = useState(null);
  const [busy, setBusy] = useState(false);
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });
  const submit = async (e) => {
    e.preventDefault();
    setBusy(true); setError(null);
    try { setDone(await post('/auth/register', form)); } catch (err) { setError(err); } finally { setBusy(false); }
  };
  if (done) {
    return (
      <div>
        <h2>Pochtangizni tekshiring 📬</h2>
        <Alert type="success">{done.message}</Alert>
        {done.devOutbox && <Alert type="info">Ishlab chiqish rejimi: xat <code>backend/data/outbox</code> papkasiga yozildi — havolani o'sha fayldan oching.</Alert>}
        <button className="btn secondary block" onClick={switchTab}>Kirish sahifasiga</button>
      </div>
    );
  }
  return (
    <form onSubmit={submit}>
      <h2>Hisob yarating</h2>
      <p className="sub">Bir daqiqada ro'yxatdan o'ting. Yangi hisob <b>Foydalanuvchi</b> roli bilan ochiladi.</p>
      <ErrorAlert error={error} />
      <div className="field"><label htmlFor="name">Ism familiya</label><input id="name" required minLength={2} maxLength={80} value={form.displayName} onChange={set('displayName')} placeholder="Ali Valiyev" autoComplete="name" /></div>
      <div className="field"><label htmlFor="remail">Email</label><input id="remail" type="email" required value={form.email} onChange={set('email')} placeholder="siz@kompaniya.uz" autoComplete="email" /></div>
      <div className="field"><label htmlFor="rpw">Parol</label><input id="rpw" type="password" required value={form.password} onChange={set('password')} autoComplete="new-password" /><StrengthBar pw={form.password} /></div>
      <div className="field"><label htmlFor="rpw2">Parolni takrorlang</label><input id="rpw2" type="password" required value={form.password2} onChange={set('password2')} autoComplete="new-password" />
        {form.password2 && form.password !== form.password2 && <span className="hint" style={{ color: 'var(--danger)' }}>Parollar mos emas</span>}</div>
      <button className="btn block" disabled={busy}>{busy ? 'Yuborilmoqda…' : "Ro'yxatdan o'tish"}</button>
    </form>
  );
}

function CenterCard({ children }) {
  return <div className="center-card"><div className="card">{children}</div></div>;
}

export function TwoFactorPage() {
  const { refresh, pending2fa, loading } = useAuth();
  const navigate = useNavigate();
  const [code, setCode] = useState('');
  const [backup, setBackup] = useState(false);
  const [error, setError] = useState(null);
  if (!loading && !pending2fa) return <Navigate to="/login" replace />;
  const submit = async (e) => {
    e.preventDefault();
    setError(null);
    try {
      const r = await post('/auth/login/2fa', { code });
      await refresh();
      navigate(r.redirect, { replace: true });
    } catch (err) {
      setError(err);
      if (err.code === 'locked' || err.code === 'no_pending_2fa') setTimeout(() => navigate('/login'), 2500);
    }
  };
  return (
    <CenterCard>
      <div style={{ fontSize: '2.2rem' }}>🔐</div>
      <h2 style={{ fontSize: '1.4rem', margin: '.4rem 0' }}>Ikki bosqichli tasdiqlash</h2>
      <p className="muted">{backup ? 'Zaxira kodlaringizdan birini kiriting (har biri bir marta ishlaydi).' : 'Autentifikator ilovangizdagi 6 xonali kodni kiriting.'}</p>
      <ErrorAlert error={error} />
      <form onSubmit={submit}>
        <div className="field">
          <input className={backup ? '' : 'code-input'} autoFocus inputMode={backup ? 'text' : 'numeric'} autoComplete="one-time-code"
            maxLength={backup ? 11 : 6} value={code} onChange={(e) => setCode(backup ? e.target.value.toUpperCase() : e.target.value.replace(/\D/g, ''))}
            placeholder={backup ? 'XXXXX-XXXXX' : '000000'} />
        </div>
        <button className="btn block">Tasdiqlash</button>
      </form>
      <div className="row between" style={{ marginTop: '1rem' }}>
        <button className="btn ghost sm" onClick={() => { setBackup(!backup); setCode(''); }}>{backup ? 'Ilova kodi bilan' : 'Zaxira kod ishlatish'}</button>
        <Link className="small" to="/login">← Orqaga</Link>
      </div>
    </CenterCard>
  );
}

export function VerifyEmailPage() {
  const [params] = useSearchParams();
  const [state, setState] = useState({ loading: true });
  useEffect(() => {
    post('/auth/verify-email', { token: params.get('token') || '' }).then(() => setState({ ok: true }), (error) => setState({ error }));
  }, [params]);
  return (
    <CenterCard>
      <h2 style={{ marginBottom: '1rem' }}>Emailni tasdiqlash</h2>
      {state.loading && <span className="spinner" />}
      {state.ok && <Alert type="success">Email tasdiqlandi! Endi tizimga kirishingiz mumkin.</Alert>}
      <ErrorAlert error={state.error} />
      {!state.loading && <Link className="btn block" to="/login">Kirish</Link>}
    </CenterCard>
  );
}

export function ForgotPasswordPage() {
  const [email, setEmail] = useState('');
  const [done, setDone] = useState(null);
  const [error, setError] = useState(null);
  const submit = async (e) => {
    e.preventDefault();
    try { setDone(await post('/auth/forgot-password', { email })); } catch (err) { setError(err); }
  };
  return (
    <CenterCard>
      <div style={{ fontSize: '2.2rem' }}>🔑</div>
      <h2 style={{ fontSize: '1.4rem', margin: '.4rem 0' }}>Parolni tiklash</h2>
      {done ? (
        <>
          <Alert type="success">{done.message}</Alert>
          {done.devOutbox && <Alert type="info">Ishlab chiqish rejimi: xat <code>backend/data/outbox</code> papkasida.</Alert>}
        </>
      ) : (
        <form onSubmit={submit}>
          <p className="muted">Emailingizni kiriting — tiklash havolasini yuboramiz (15 daqiqa amal qiladi).</p>
          <ErrorAlert error={error} />
          <div className="field"><label>Email</label><input type="email" required value={email} onChange={(e) => setEmail(e.target.value)} /></div>
          <button className="btn block">Havola yuborish</button>
        </form>
      )}
      <p style={{ marginTop: '1rem' }}><Link className="small" to="/login">← Kirish sahifasiga</Link></p>
    </CenterCard>
  );
}

export function ResetPasswordPage() {
  const [params] = useSearchParams();
  const token = params.get('token') || '';
  const [valid, setValid] = useState(null);
  const [form, setForm] = useState({ password: '', password2: '' });
  const [error, setError] = useState(null);
  const [done, setDone] = useState(false);
  useEffect(() => { post('/auth/reset-password/check', { token }).then(() => setValid(true), (e) => { setValid(false); setError(e); }); }, [token]);
  const submit = async (e) => {
    e.preventDefault();
    setError(null);
    try { await post('/auth/reset-password', { token, ...form }); setDone(true); } catch (err) { setError(err); }
  };
  return (
    <CenterCard>
      <h2 style={{ fontSize: '1.4rem', marginBottom: '.8rem' }}>Yangi parol o'rnatish</h2>
      {valid === null && <span className="spinner" />}
      <ErrorAlert error={error} />
      {done && <><Alert type="success">Parol yangilandi. Barcha qurilmalardagi eski sessiyalar yopildi.</Alert><Link className="btn block" to="/login">Kirish</Link></>}
      {valid && !done && (
        <form onSubmit={submit}>
          <div className="field"><label>Yangi parol</label><input type="password" required autoComplete="new-password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} /><StrengthBar pw={form.password} /></div>
          <div className="field"><label>Takrorlang</label><input type="password" required autoComplete="new-password" value={form.password2} onChange={(e) => setForm({ ...form, password2: e.target.value })} /></div>
          <button className="btn block">Saqlash</button>
        </form>
      )}
      {valid === false && <Link to="/forgot-password">Yangi havola so'rash</Link>}
    </CenterCard>
  );
}

export function LinkGooglePage() {
  const { refresh } = useAuth();
  const navigate = useNavigate();
  const [info, setInfo] = useState(null);
  const [form, setForm] = useState({ password: '', code: '' });
  const [error, setError] = useState(null);
  useEffect(() => { get('/auth/google/link').then(setInfo, setError); }, []);
  const submit = async (e) => {
    e.preventDefault();
    setError(null);
    try { const r = await post('/auth/google/link', form); await refresh(); navigate(r.redirect, { replace: true }); } catch (err) { setError(err); }
  };
  return (
    <CenterCard>
      <div style={{ fontSize: '2.2rem' }}>🔗</div>
      <h2 style={{ fontSize: '1.4rem', margin: '.4rem 0' }}>Google akkauntini bog'lash</h2>
      <ErrorAlert error={error} />
      {info && (
        <form onSubmit={submit}>
          <Alert type="info"><b>{info.email}</b> bilan hisob allaqachon mavjud. Bu siz ekanligingizni tasdiqlash uchun mavjud hisob parolini kiriting — shundan keyin Google akkaunt bog'lanadi.</Alert>
          <div className="field"><label>Mavjud hisob paroli</label><input type="password" required autoFocus value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} /></div>
          {info.needTotp && <div className="field"><label>2FA kodi</label><input className="code-input" maxLength={6} value={form.code} onChange={(e) => setForm({ ...form, code: e.target.value.replace(/\D/g, '') })} /></div>}
          <button className="btn block">Tasdiqlash va bog'lash</button>
        </form>
      )}
      <p style={{ marginTop: '1rem' }}><Link className="small" to="/login">Bekor qilish</Link></p>
    </CenterCard>
  );
}
