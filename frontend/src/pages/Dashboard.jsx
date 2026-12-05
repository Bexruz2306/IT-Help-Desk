import { Link } from 'react-router-dom';
import { get } from '../api';
import { useAuth } from '../auth';
import { ago, Loading, PageHead, PriorityBadge, StatusBadge, useLoad } from '../ui';

export default function Dashboard() {
  const { user, can } = useAuth();
  const stats = useLoad(() => get('/dashboard'));
  const recent = useLoad(() => get('/tickets'));
  const s = stats.data || {};
  const isTech = can('ticket:close');
  const cards = [
    can('ticket:create') && { ico: '🎫', c: 'indigo', v: s.myOpen, l: 'Mening ochiq tiketlarim', to: '/tickets?view=mine' },
    isTech && { ico: '🛠️', c: 'amber', v: s.assignedOpen, l: 'Menga biriktirilgan', to: '/tickets?view=assigned' },
    can('ticket:assign') && { ico: '📥', c: 'rose', v: s.unassigned, l: 'Biriktirilmagan', to: '/tickets?view=unassigned' },
    { ico: '✅', c: 'green', v: s.closed, l: 'Yopilgan', to: '/tickets?status=closed' },
    { ico: '📊', c: 'cyan', v: s.total, l: "Ko'rinadigan jami", to: '/tickets' },
  ].filter(Boolean);
  const hour = new Date().getHours();
  const greet = hour < 12 ? 'Xayrli tong' : hour < 18 ? 'Xayrli kun' : 'Xayrli kech';

  return (
    <>
      <PageHead title={`${greet}, ${user.displayName.split(' ')[0]}!`} sub={`Rolingiz: ${user.roleTitles.join(', ')}. Bugun nima qilamiz?`}>
        {can('ticket:create') && <Link className="btn" to="/tickets/new">➕ Yangi tiket</Link>}
      </PageHead>
      {stats.loading ? <Loading /> : (
        <div className="stats">
          {cards.map((c) => (
            <Link key={c.l} to={c.to} className="card stat" style={{ color: 'inherit', textDecoration: 'none' }}>
              <div className={`ico ${c.c}`}>{c.ico}</div>
              <div><b>{c.v}</b><span>{c.l}</span></div>
            </Link>
          ))}
        </div>
      )}
      {!user.totpEnabled && !user.roles.includes('user') && (
        <div className="alert warning"><span>⚠️</span><div>Hisobingizda yuqori huquqlar bor, lekin ikki bosqichli himoya (2FA) yoqilmagan. <Link to="/account">Hozir yoqing →</Link></div></div>
      )}
      <div className="card">
        <div className="card-head"><h2>So'nggi tiketlar</h2><Link to="/tickets" className="small">Barchasi →</Link></div>
        {recent.loading ? <Loading /> : recent.data.tickets.length === 0 ? (
          <div className="empty"><div className="big">🎉</div>Hozircha tiketlar yo'q.</div>
        ) : (
          <div className="table-wrap"><table><tbody>
            {recent.data.tickets.slice(0, 6).map((t) => (
              <tr key={t.id}>
                <td style={{ width: 60 }} className="muted mono">#{t.id}</td>
                <td><Link to={`/tickets/${t.id}`}><b>{t.title}</b></Link><div className="small muted">{t.creator_name} · {ago(t.updated_at)}</div></td>
                <td><PriorityBadge p={t.priority} /></td>
                <td style={{ textAlign: 'right' }}><StatusBadge s={t.status} /></td>
              </tr>
            ))}
          </tbody></table></div>
        )}
      </div>
    </>
  );
}
