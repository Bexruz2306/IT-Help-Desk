import { useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { del, get, post } from '../api';
import { useAuth } from '../auth';
import { ago, Alert, device, ErrorAlert, fmt, initials, Loading, Modal, PageHead, PasswordInput, ResultBadge, useLoad, useToast } from '../ui';

export function AdminUsers() {
  const [q, setQ] = useState('');
  const [search, setSearch] = useState('');
  const navigate = useNavigate();
  const { data, loading } = useLoad(() => get(`/admin/users?q=${encodeURIComponent(search)}`), [search]);
  return (
    <>
      <PageHead title="Foydalanuvchilar" sub="Rollarni boshqarish, bloklash va foydalanuvchi nomidan kirish.">
        <form onSubmit={(e) => { e.preventDefault(); setSearch(q); }} className="row">
          <input style={{ width: 260 }} placeholder="Email yoki ism bo'yicha qidirish" value={q} onChange={(e) => setQ(e.target.value)} />
          <button className="btn secondary">Qidirish</button>
        </form>
      </PageHead>
      <div className="card">
        {loading ? <Loading /> : (
          <div className="table-wrap"><table>
            <thead><tr><th>Foydalanuvchi</th><th>Rollar</th><th>Holat</th><th>Xavfsizlik</th><th>Sessiyalar</th></tr></thead>
            <tbody>{data.users.map((u) => (
              <tr key={u.id} className="clickable" onClick={() => navigate(`/admin/users/${u.id}`)}>
                <td><div className="row" style={{ gap: '.7rem', flexWrap: 'nowrap' }}><div className="avatar">{initials(u.display_name)}</div><div><b>{u.display_name}</b><div className="small muted">{u.email}</div></div></div></td>
                <td>{u.roles || <span className="muted">—</span>}</td>
                <td>{u.is_blocked ? <span className="badge r-failure">Bloklangan</span> : u.email_verified ? <span className="badge r-success">Faol</span> : <span className="badge r-info">Tasdiqlanmagan</span>}</td>
                <td className="small">{u.totp_enabled ? '🛡️ 2FA' : ''} {u.google ? '🔗 Google' : ''}</td>
                <td>{u.sessions}</td>
              </tr>
            ))}</tbody>
          </table></div>
        )}
      </div>
    </>
  );
}

export function AdminUser() {
  const { id } = useParams();
  const toast = useToast();
  const navigate = useNavigate();
  const { refresh } = useAuth();
  const { data, loading, error, reload } = useLoad(() => get(`/admin/users/${id}`), [id]);
  const [actErr, setActErr] = useState(null);
  const [imp, setImp] = useState(false);
  if (loading) return <Loading />;
  if (error) return <ErrorAlert error={error} />;
  const { user: u, roles, isSelf, sessions } = data;
  const run = async (fn, msg) => { setActErr(null); try { await fn(); toast(msg); reload(); } catch (e) { setActErr(e); } };
  const toggleRole = (role, has) => run(() => post(`/admin/users/${u.id}/roles`, { role, action: has ? 'revoke' : 'grant' }), has ? 'Rol olindi' : 'Rol berildi');

  return (
    <>
      <div className="small" style={{ marginBottom: '.6rem' }}><Link to="/admin/users">← Foydalanuvchilar</Link></div>
      <PageHead title={<span className="row" style={{ gap: '.8rem' }}><span className="avatar" style={{ width: 46, height: 46 }}>{initials(u.displayName)}</span>{u.displayName}</span>} sub={u.email}>
        {!isSelf && !u.roles.includes('admin') && !u.isBlocked && <button className="btn" onClick={() => setImp(true)}>👤 Foydalanuvchi nomidan kirish</button>}
      </PageHead>
      <ErrorAlert error={actErr} />
      {isSelf && <Alert type="info">Bu sizning hisobingiz — o'z rolingizni o'zgartirish va o'zingizni bloklash taqiqlangan.</Alert>}
      <div className="grid-2" style={{ alignItems: 'start' }}>
        <div className="card">
          <div className="card-head"><h2>Rollar</h2></div>
          <div className="card-body stack">
            {roles.map((r) => {
              const has = u.roles.includes(r.name);
              return (
                <div key={r.name} className="row between" style={{ padding: '.7rem .9rem', border: '1px solid var(--border)', borderRadius: 12 }}>
                  <div><b>{r.title}</b><div className="small muted">{r.description}</div></div>
                  <button className={`btn sm ${has ? 'secondary' : ''}`} disabled={isSelf} onClick={() => toggleRole(r.name, has)}>{has ? 'Olib tashlash' : 'Berish'}</button>
                </div>
              );
            })}
          </div>
        </div>
        <div className="stack">
          <div className="card"><div className="card-body">
            <dl className="kv">
              <dt>Holat</dt><dd>{u.isBlocked ? <span className="badge r-failure">Bloklangan</span> : <span className="badge r-success">Faol</span>}</dd>
              <dt>Email</dt><dd>{u.emailVerified ? 'tasdiqlangan' : 'tasdiqlanmagan'}</dd>
              <dt>2FA</dt><dd>{u.totpEnabled ? 'yoqilgan' : "o'chirilgan"}</dd>
              <dt>Google</dt><dd>{u.googleLinked ? "bog'langan" : '—'}</dd>
            </dl>
            {!isSelf && (
              <div style={{ marginTop: '1rem' }}>
                {u.isBlocked
                  ? <button className="btn success sm" onClick={() => run(() => post(`/admin/users/${u.id}/block`, { action: 'unblock' }), 'Blokdan chiqarildi')}>Blokdan chiqarish</button>
                  : <button className="btn danger sm" onClick={() => run(() => post(`/admin/users/${u.id}/block`, { action: 'block' }), 'Bloklandi, sessiyalari yopildi')}>Bloklash</button>}
              </div>
            )}
          </div></div>
          <div className="card">
            <div className="card-head"><h2>Sessiyalar ({sessions.length})</h2></div>
            <div className="card-body stack">
              {sessions.length === 0 && <p className="muted" style={{ margin: 0 }}>Faol sessiya yo'q.</p>}
              {sessions.map((s) => (
                <div key={s.ref} className="row between">
                  <div><b>{device(s.user_agent)}</b><div className="small muted">{s.ip} · {ago(s.last_seen)}</div></div>
                  <button className="btn ghost sm" onClick={() => run(() => del(`/admin/sessions/${s.ref}`), 'Sessiya yopildi')}>Yopish</button>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
      {imp && <ImpersonateModal target={u} onClose={() => setImp(false)} onDone={async () => { await refresh(); toast(`${u.displayName} nomidan kirdingiz`); navigate('/dashboard'); }} />}
    </>
  );
}

function ImpersonateModal({ target, onClose, onDone }) {
  const info = useLoad(() => get('/admin/impersonation-info'));
  const [f, setF] = useState({ reason: '', password: '', code: '' });
  const [error, setError] = useState(null);
  const submit = async () => {
    setError(null);
    try { await post(`/admin/users/${target.id}/impersonate`, f); onDone(); } catch (e) { setError(e); }
  };
  const needTotp = info.data?.needTotp;
  return (
    <Modal title={`${target.displayName} nomidan kirish`} onClose={onClose}
      footer={<><button className="btn secondary" onClick={onClose}>Bekor</button><button className="btn" disabled={f.reason.trim().length < 5} onClick={submit}>Boshlash</button></>}>
      <Alert type="warning">Sessiya {info.data?.maxMinutes ?? 30} daqiqadan keyin avtomatik tugaydi. Ekranda banner ko'rinadi, barcha amallar auditga <b>sizning va foydalanuvchining ID</b>si bilan yoziladi.</Alert>
      <ErrorAlert error={error} />
      <div className="field"><label>Sabab</label><input autoFocus value={f.reason} maxLength={300} onChange={(e) => setF({ ...f, reason: e.target.value })} placeholder="Masalan: Tiket #12 dagi muammoni qayta ko'rish" /></div>
      {needTotp
        ? <div className="field"><label>Sizning 2FA kodingiz</label><input className="code-input" inputMode="numeric" maxLength={6} value={f.code} onChange={(e) => setF({ ...f, code: e.target.value.replace(/\D/g, '') })} /></div>
        : <div className="field"><label>Sizning parolingiz (qayta tasdiqlash)</label><PasswordInput autoComplete="current-password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} /></div>}
    </Modal>
  );
}

export function AdminSessions() {
  const toast = useToast();
  const { data, loading, reload } = useLoad(() => get('/admin/sessions'));
  const revoke = async (ref) => { await del(`/admin/sessions/${ref}`); toast('Sessiya yopildi'); reload(); };
  return (
    <>
      <PageHead title="Faol sessiyalar" sub="Tizimdagi barcha amaldagi sessiyalar. Shubhali sessiyani darhol yopish mumkin." />
      <div className="card">
        {loading ? <Loading /> : (
          <div className="table-wrap"><table>
            <thead><tr><th>Foydalanuvchi</th><th>Qurilma</th><th>IP</th><th>Kirgan</th><th>So'nggi faollik</th><th></th></tr></thead>
            <tbody>{data.sessions.map((s) => (
              <tr key={s.ref}>
                <td><b>{s.email}</b>{s.impersonating && <div><span className="imp-tag">impersonation → #{s.impersonating}</span></div>}{s.ref === data.currentRef && <div><span className="badge plain role-chip">Joriy</span></div>}</td>
                <td>{device(s.user_agent)}</td><td className="small muted">{s.ip}</td>
                <td className="small">{fmt(s.created_at)}</td><td className="small">{ago(s.last_seen)}</td>
                <td style={{ textAlign: 'right' }}>{s.ref !== data.currentRef && <button className="btn ghost sm" onClick={() => revoke(s.ref)}>Yopish</button>}</td>
              </tr>
            ))}</tbody>
          </table></div>
        )}
      </div>
    </>
  );
}

export function AdminAudit() {
  const [filters, setFilters] = useState({ event: '', user_id: '', result: '' });
  const [applied, setApplied] = useState(filters);
  const qs = new URLSearchParams(applied).toString();
  const { data, loading } = useLoad(() => get(`/admin/audit?${qs}`), [qs]);
  const set = (k) => (e) => setFilters({ ...filters, [k]: e.target.value });
  return (
    <>
      <PageHead title="Audit jurnali" sub="O'zgarmas (append-only) va hash-zanjir bilan himoyalangan.">
        {data && (data.chain.ok
          ? <span className="chain-ok">🔒 Zanjir butun</span>
          : <span className="chain-bad">⚠️ Zanjir buzilgan: #{data.chain.brokenAt}</span>)}
      </PageHead>
      <form className="row" style={{ marginBottom: '1rem' }} onSubmit={(e) => { e.preventDefault(); setApplied(filters); }}>
        <input style={{ width: 220 }} placeholder="Hodisa (masalan: impersonation)" value={filters.event} onChange={set('event')} />
        <input style={{ width: 140 }} placeholder="Foydalanuvchi ID" value={filters.user_id} onChange={set('user_id')} />
        <select style={{ width: 170 }} value={filters.result} onChange={set('result')}>
          <option value="">Barcha natijalar</option><option value="success">Muvaffaqiyatli</option><option value="failure">Xato</option><option value="denied">Rad etildi</option><option value="info">Info</option>
        </select>
        <button className="btn secondary">Filtrlash</button>
      </form>
      <div className="card">
        {loading ? <Loading /> : (
          <div className="table-wrap"><table>
            <thead><tr><th>#</th><th>Vaqt</th><th>Hodisa</th><th>Natija</th><th>Foydalanuvchi</th><th>Impersonator</th><th>Obyekt</th><th>IP</th><th>Tafsilotlar</th></tr></thead>
            <tbody>{data.rows.map((r) => (
              <tr key={r.id} style={r.impersonator_id ? { background: '#fffbeb' } : undefined}>
                <td className="mono muted">{r.id}</td>
                <td className="small" style={{ whiteSpace: 'nowrap' }}>{fmt(r.ts)}</td>
                <td className="mono">{r.event}</td>
                <td><ResultBadge r={r.result} /></td>
                <td className="small">{r.user_id ? <>#{r.user_id} {r.user_email}</> : '—'}</td>
                <td className="small">{r.impersonator_id ? <span className="imp-tag">#{r.impersonator_id} {r.impersonator_email}</span> : '—'}</td>
                <td className="small">{r.target_type ? `${r.target_type}:${r.target_id}` : '—'}</td>
                <td className="small muted">{r.ip}</td>
                <td><div className="details-json">{r.details}</div></td>
              </tr>
            ))}</tbody>
          </table></div>
        )}
      </div>
    </>
  );
}
