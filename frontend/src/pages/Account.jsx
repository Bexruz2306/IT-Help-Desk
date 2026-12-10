import QRCode from 'qrcode';
import { useEffect, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { del, get, patch, post } from '../api';
import { useAuth } from '../auth';
import { ago, Alert, device, ErrorAlert, fmt, Loading, Modal, PageHead, ResultBadge, StrengthBar, useLoad, useToast } from '../ui';

export default function Account() {
  const { user, impersonator, googleEnabled } = useAuth();
  const [params] = useSearchParams();
  return (
    <>
      <PageHead title="Sozlamalar va xavfsizlik" sub={user.email} />
      {params.get('linked') && <Alert type="success">Google akkaunt muvaffaqiyatli bog'landi.</Alert>}
      {impersonator && <Alert type="warning">Impersonation rejimida parol, 2FA va sessiyalarni o'zgartirish taqiqlangan.</Alert>}
      <div className="grid-2" style={{ alignItems: 'start' }}>
        <div className="stack">
          <Profile />
          <TwoFactor />
          <Google enabled={googleEnabled} />
        </div>
        <div className="stack">
          <Password />
          <Sessions />
        </div>
      </div>
      <div style={{ marginTop: '1rem' }}><Activity /></div>
    </>
  );
}

function Section({ title, icon, children, right }) {
  return (
    <div className="card">
      <div className="card-head"><h2 className="section-title"><span>{icon}</span>{title}</h2>{right}</div>
      <div className="card-body">{children}</div>
    </div>
  );
}

function Profile() {
  const { user, refresh } = useAuth();
  const toast = useToast();
  const [name, setName] = useState(user.displayName);
  const [error, setError] = useState(null);
  const save = async (e) => {
    e.preventDefault();
    try { await patch('/account/profile', { displayName: name }); await refresh(); toast('Profil saqlandi'); setError(null); } catch (err) { setError(err); }
  };
  return (
    <Section title="Profil" icon="👤">
      <ErrorAlert error={error} />
      <form onSubmit={save}>
        <div className="field"><label>Ism familiya</label><input value={name} maxLength={80} onChange={(e) => setName(e.target.value)} /></div>
        <dl className="kv" style={{ marginBottom: '1rem' }}>
          <dt>Email</dt><dd>{user.email} {user.emailVerified && <span className="badge r-success">tasdiqlangan</span>}</dd>
          <dt>Rollar</dt><dd className="row" style={{ gap: '.3rem' }}>{user.roleTitles.map((r) => <span key={r} className="badge plain role-chip">{r}</span>)}</dd>
        </dl>
        <button className="btn sm">Saqlash</button>
      </form>
    </Section>
  );
}

function Password() {
  const { user } = useAuth();
  const toast = useToast();
  const [f, setF] = useState({ currentPassword: '', password: '', password2: '' });
  const [error, setError] = useState(null);
  const save = async (e) => {
    e.preventDefault();
    try { const r = await post('/account/password', f); toast(r.message); setF({ currentPassword: '', password: '', password2: '' }); setError(null); } catch (err) { setError(err); }
  };
  return (
    <Section title={user.hasPassword ? "Parolni o'zgartirish" : "Parol o'rnatish"} icon="🔑">
      <ErrorAlert error={error} />
      <form onSubmit={save}>
        {user.hasPassword && <div className="field"><label>Joriy parol</label><input type="password" autoComplete="current-password" required value={f.currentPassword} onChange={(e) => setF({ ...f, currentPassword: e.target.value })} /></div>}
        <div className="field"><label>Yangi parol</label><input type="password" autoComplete="new-password" required value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} /><StrengthBar pw={f.password} /></div>
        <div className="field"><label>Takrorlang</label><input type="password" autoComplete="new-password" required value={f.password2} onChange={(e) => setF({ ...f, password2: e.target.value })} /></div>
        <button className="btn sm">Saqlash</button>
        <p className="small muted" style={{ marginBottom: 0 }}>Parol o'zgarganda boshqa qurilmalardagi barcha sessiyalar yopiladi.</p>
      </form>
    </Section>
  );
}

function TwoFactor() {
  const { user, refresh } = useAuth();
  const toast = useToast();
  const [setup, setSetup] = useState(null);
  const [qr, setQr] = useState('');
  const [code, setCode] = useState('');
  const [codes, setCodes] = useState(null);
  const [error, setError] = useState(null);
  const [modal, setModal] = useState(null);
  const info = useLoad(() => get('/account'), [user.totpEnabled]);

  useEffect(() => { if (setup) QRCode.toDataURL(setup.otpauth, { margin: 1, width: 360 }).then(setQr); }, [setup]);

  const run = async (fn) => { setError(null); try { await fn(); } catch (e) { setError(e); } };
  const start = () => run(async () => setSetup(await post('/account/2fa/setup')));
  const enable = (e) => { e.preventDefault(); run(async () => { const r = await post('/account/2fa/enable', { code }); setCodes(r.codes); setSetup(null); setCode(''); await refresh(); toast('2FA yoqildi'); }); };
  const confirmAction = (c) => run(async () => {
    if (modal === 'disable') { await post('/account/2fa/disable', { code: c }); await refresh(); toast("2FA o'chirildi"); }
    else { const r = await post('/account/2fa/backup-codes', { code: c }); setCodes(r.codes); info.reload(); }
    setModal(null);
  });

  return (
    <Section title="Ikki bosqichli himoya (2FA)" icon="🛡️" right={user.totpEnabled ? <span className="badge r-success">Yoqilgan</span> : <span className="badge r-info">O'chirilgan</span>}>
      <ErrorAlert error={error} />
      {codes && (
        <div style={{ marginBottom: '1rem' }}>
          <Alert type="warning"><b>Zaxira kodlarni hozir saqlab qo'ying!</b> Ular faqat bir marta ko'rsatiladi; har biri bir marta ishlaydi.</Alert>
          <div className="codes">{codes.map((c) => <span key={c}>{c}</span>)}</div>
          <div className="row" style={{ marginTop: '.7rem' }}>
            <button className="btn secondary sm" onClick={() => navigator.clipboard?.writeText(codes.join('\n')).then(() => toast('Nusxalandi'))}>📋 Nusxalash</button>
            <button className="btn ghost sm" onClick={() => setCodes(null)}>Saqladim</button>
          </div>
        </div>
      )}
      {!user.totpEnabled && !setup && (
        <>
          <p className="muted" style={{ marginTop: 0 }}>Parolingiz o'g'irlansa ham hisobingiz himoyalangan bo'ladi. Google Authenticator, Microsoft Authenticator yoki Authy ilovasidan foydalaning.</p>
          <button className="btn" onClick={start}>2FA ni yoqish</button>
        </>
      )}
      {setup && (
        <form onSubmit={enable}>
          <div className="qr">
            {qr ? <img src={qr} alt="2FA QR kod" /> : <span className="spinner" />}
            <div style={{ flex: 1, minWidth: 180 }}>
              <ol className="small" style={{ paddingLeft: '1.1rem', marginTop: 0 }}>
                <li>Ilovada QR kodni skanerlang</li>
                <li>Yoki kalitni qo'lda kiriting:<div className="mono" style={{ wordBreak: 'break-all', margin: '.3rem 0' }}>{setup.secret}</div></li>
                <li>Ilova ko'rsatgan 6 xonali kodni kiriting</li>
              </ol>
            </div>
          </div>
          <div className="field" style={{ marginTop: '1rem' }}><input className="code-input" inputMode="numeric" maxLength={6} value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, ''))} placeholder="000000" /></div>
          <div className="row"><button className="btn" disabled={code.length !== 6}>Tasdiqlash va yoqish</button><button type="button" className="btn ghost" onClick={() => setSetup(null)}>Bekor</button></div>
        </form>
      )}
      {user.totpEnabled && !codes && (
        <>
          <p className="muted" style={{ marginTop: 0 }}>Qolgan zaxira kodlar: <b>{info.data?.backupCodesLeft ?? '…'}</b> / 10</p>
          <div className="row">
            <button className="btn secondary sm" onClick={() => setModal('codes')}>Yangi zaxira kodlar</button>
            <button className="btn ghost sm" style={{ color: 'var(--danger)' }} onClick={() => setModal('disable')}>2FA ni o'chirish</button>
          </div>
        </>
      )}
      {modal && <CodeModal title={modal === 'disable' ? "2FA ni o'chirish" : 'Yangi zaxira kodlar'} onClose={() => setModal(null)} onSubmit={confirmAction} />}
    </Section>
  );
}

export function CodeModal({ title, onClose, onSubmit }) {
  const [c, setC] = useState('');
  return (
    <Modal title={title} onClose={onClose}
      footer={<><button className="btn secondary" onClick={onClose}>Bekor</button><button className="btn" disabled={c.length !== 6} onClick={() => onSubmit(c)}>Tasdiqlash</button></>}>
      <p className="muted">Davom etish uchun autentifikator ilovasidagi joriy kodni kiriting.</p>
      <input className="code-input" autoFocus inputMode="numeric" maxLength={6} value={c} onChange={(e) => setC(e.target.value.replace(/\D/g, ''))} />
    </Modal>
  );
}

function Google({ enabled }) {
  const { user, refresh } = useAuth();
  const toast = useToast();
  const [error, setError] = useState(null);
  const unlink = async () => {
    try { await post('/account/google/unlink'); await refresh(); toast('Google uzildi'); } catch (e) { setError(e); }
  };
  return (
    <Section title="Google akkaunt" icon="🔗" right={user.googleLinked ? <span className="badge r-success">Bog'langan</span> : null}>
      <ErrorAlert error={error} />
      {user.googleLinked ? (
        <button className="btn secondary sm" onClick={unlink}>Google'ni uzish</button>
      ) : enabled ? (
        <a className="btn secondary sm" href="https://api.77-216-186-171.sslip.io/api/auth/google?mode=link">Google akkauntini bog'lash</a>
      ) : (
        <p className="muted small" style={{ margin: 0 }}>Google OAuth serverda sozlanmagan (.env → GOOGLE_CLIENT_ID).</p>
      )}
    </Section>
  );
}

function Sessions() {
  const toast = useToast();
  const navigate = useNavigate();
  const { refresh } = useAuth();
  const { data, loading, reload } = useLoad(() => get('/account/sessions'));
  const [error, setError] = useState(null);
  const revoke = async (ref) => {
    try {
      const r = await del(`/account/sessions/${ref}`);
      if (r.loggedOut) { await refresh(); navigate('/login'); return; }
      toast('Sessiya yopildi'); reload();
    } catch (e) { setError(e); }
  };
  const all = async () => {
    try { await post('/account/sessions/revoke-all'); await refresh(); navigate('/login'); } catch (e) { setError(e); }
  };
  return (
    <Section title="Faol sessiyalar" icon="🖥️" right={<button className="btn danger sm" onClick={all}>Barcha qurilmalardan chiqish</button>}>
      <ErrorAlert error={error} />
      {loading ? <Loading /> : (
        <div className="stack">
          {data.sessions.map((s) => (
            <div key={s.ref} className="row between" style={{ padding: '.7rem .9rem', border: '1px solid var(--border)', borderRadius: 12, background: s.ref === data.currentRef ? 'var(--primary-50)' : undefined }}>
              <div>
                <b>{device(s.user_agent)}</b> {s.ref === data.currentRef && <span className="badge role-chip plain">Joriy</span>}
                <div className="small muted">{s.ip} · faol {ago(s.last_seen)} · kirgan {fmt(s.created_at)}</div>
              </div>
              <button className="btn ghost sm" onClick={() => revoke(s.ref)}>Yopish</button>
            </div>
          ))}
          <p className="small muted" style={{ margin: 0 }}>Sessiya {data.idleMinutes} daqiqa harakatsizlikdan so'ng va 8 soatdan keyin avtomatik tugaydi.</p>
        </div>
      )}
    </Section>
  );
}

function Activity() {
  const { data, loading } = useLoad(() => get('/account/activity'));
  return (
    <Section title="Hisobimdagi faoliyat" icon="📜">
      {loading ? <Loading /> : (
        <div className="table-wrap" style={{ maxHeight: 360, overflowY: 'auto' }}><table>
          <thead><tr><th>Vaqt</th><th>Hodisa</th><th>Natija</th><th>IP</th><th>Kim tomonidan</th></tr></thead>
          <tbody>{data.rows.map((r) => (
            <tr key={r.id}>
              <td className="small">{fmt(r.ts)}</td><td className="mono">{r.event}</td><td><ResultBadge r={r.result} /></td><td className="small muted">{r.ip}</td>
              <td>{r.impersonator_email ? <span className="imp-tag">👤 admin: {r.impersonator_email}</span> : <span className="muted small">o'zim</span>}</td>
            </tr>
          ))}</tbody>
        </table></div>
      )}
    </Section>
  );
}
