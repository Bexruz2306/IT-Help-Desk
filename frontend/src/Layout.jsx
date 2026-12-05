import { useEffect, useState } from 'react';
import { NavLink, Outlet, useNavigate } from 'react-router-dom';
import { post } from './api';
import { useAuth } from './auth';
import { initials, useToast } from './ui';

function ImpersonationBanner() {
  const { user, impersonator, impersonation, refresh } = useAuth();
  const navigate = useNavigate();
  const toast = useToast();
  const [left, setLeft] = useState('');
  useEffect(() => {
    if (!impersonation) return undefined;
    const tick = () => {
      const ms = impersonation.startedAt + 30 * 60 * 1000 - Date.now();
      setLeft(ms > 0 ? `${Math.floor(ms / 60000)}:${String(Math.floor((ms % 60000) / 1000)).padStart(2, '0')}` : '0:00');
    };
    tick();
    const id = setInterval(tick, 1000);
    return () => clearInterval(id);
  }, [impersonation]);
  if (!impersonator) return null;
  const stop = async () => {
    const r = await post('/impersonation/stop');
    await refresh();
    toast('Impersonation tugatildi — admin sessiyasiga qaytdingiz');
    navigate(r.redirect);
  };
  return (
    <div className="imp-banner" role="alert">
      <span className="pill">IMPERSONATION</span>
      <span className="grow">
        Siz <b>{impersonator.displayName}</b> ({impersonator.email}) sifatida <b>{user.displayName}</b> ({user.email}) nomidan ishlayapsiz.
        Barcha amallar auditga ikkala ID bilan yoziladi. Sabab: <i>{impersonation?.reason}</i> · Qolgan vaqt: <b>{left}</b>
      </span>
      <button className="btn sm" onClick={stop}>Admin sessiyasiga qaytish</button>
    </div>
  );
}

export default function Layout() {
  const { user, can, refresh } = useAuth();
  const navigate = useNavigate();
  const anyAdmin = can('admin:users:read') || can('admin:audit:read') || can('admin:sessions:manage');
  const logout = async () => {
    await post('/auth/logout').catch(() => {});
    await refresh();
    navigate('/login');
  };
  return (
    <div className="layout">
      <aside className="sidebar">
        <div className="brand"><img src="/favicon.svg" alt="" width="32" /> IT Help Desk</div>
        <nav className="nav">
          <NavLink to="/dashboard"><span className="i">🏠</span>Bosh sahifa</NavLink>
          <div className="nav-title">Tiketlar</div>
          <NavLink to="/tickets" end><span className="i">🎫</span>Tiketlar</NavLink>
          {can('ticket:create') && <NavLink to="/tickets/new"><span className="i">➕</span>Yangi tiket</NavLink>}
          {anyAdmin && <div className="nav-title">Administrator</div>}
          {can('admin:users:read') && <NavLink to="/admin/users"><span className="i">👥</span>Foydalanuvchilar</NavLink>}
          {can('admin:sessions:manage') && <NavLink to="/admin/sessions"><span className="i">🖥️</span>Faol sessiyalar</NavLink>}
          {can('admin:audit:read') && <NavLink to="/admin/audit"><span className="i">📜</span>Audit jurnali</NavLink>}
          <div className="nav-title">Hisob</div>
          <NavLink to="/account"><span className="i">⚙️</span>Sozlamalar va xavfsizlik</NavLink>
        </nav>
        <div className="me">
          <div className="avatar">{initials(user.displayName)}</div>
          <div className="who"><b title={user.email}>{user.displayName}</b><span>{user.roleTitles.join(', ') || 'Rolsiz'}</span></div>
          <button onClick={logout} title="Chiqish">⎋</button>
        </div>
      </aside>
      <div className="main">
        <ImpersonationBanner />
        <div className="content"><Outlet /></div>
      </div>
    </div>
  );
}
