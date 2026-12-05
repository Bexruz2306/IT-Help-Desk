import { useState } from 'react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { get, patch, post } from '../api';
import { useAuth } from '../auth';
import {
  ago, Alert, CATEGORY, ErrorAlert, fmt, initials, Loading, Modal, PageHead, PRIORITY, PriorityBadge, STATUS, StatusBadge, useLoad, useToast,
} from '../ui';

export function TicketList() {
  const { can } = useAuth();
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const view = params.get('view') || '';
  const status = params.get('status') || '';
  const { data, loading, error } = useLoad(() => get(`/tickets?view=${view}&status=${status}`), [view, status]);
  const setP = (k, v) => { const p = new URLSearchParams(params); if (v) p.set(k, v); else p.delete(k); setParams(p); };
  const views = [
    ['', 'Hammasi'],
    can('ticket:create') && ['mine', 'Men ochganlar'],
    can('ticket:read:assigned') && ['assigned', 'Menga biriktirilgan'],
    can('ticket:assign') && ['unassigned', 'Biriktirilmagan'],
  ].filter(Boolean);

  return (
    <>
      <PageHead title="Tiketlar" sub="Faqat sizga ruxsat etilgan tiketlar ko'rsatiladi.">
        {can('ticket:create') && <Link className="btn" to="/tickets/new">➕ Yangi tiket</Link>}
      </PageHead>
      <div className="row between" style={{ marginBottom: '1rem' }}>
        <div className="filters">{views.map(([v, l]) => <button key={v} className={`chip ${view === v ? 'active' : ''}`} onClick={() => setP('view', v)}>{l}</button>)}</div>
        <select style={{ width: 200 }} value={status} onChange={(e) => setP('status', e.target.value)}>
          <option value="">Barcha holatlar</option>
          {Object.entries(STATUS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select>
      </div>
      <ErrorAlert error={error} />
      <div className="card">
        {loading ? <Loading /> : data.tickets.length === 0 ? (
          <div className="empty"><div className="big">📭</div>Bu filtr bo'yicha tiket topilmadi.</div>
        ) : (
          <div className="table-wrap"><table>
            <thead><tr><th>#</th><th>Mavzu</th><th>Toifa</th><th>Muhimlik</th><th>Holat</th><th>Ijrochi</th><th>Yangilangan</th></tr></thead>
            <tbody>
              {data.tickets.map((t) => (
                <tr key={t.id} className="clickable" onClick={() => navigate(`/tickets/${t.id}`)}>
                  <td className="mono muted">#{t.id}</td>
                  <td><b>{t.title}</b><div className="small muted">{t.creator_name}</div></td>
                  <td>{CATEGORY[t.category]}</td>
                  <td><PriorityBadge p={t.priority} /></td>
                  <td><StatusBadge s={t.status} /></td>
                  <td>{t.assignee_name || <span className="muted">—</span>}</td>
                  <td className="small muted">{ago(t.updated_at)}</td>
                </tr>
              ))}
            </tbody>
          </table></div>
        )}
      </div>
    </>
  );
}

function TicketForm({ initial, onSubmit, submitLabel }) {
  const [form, setForm] = useState(initial || { title: '', description: '', category: 'software', priority: 'medium' });
  const [error, setError] = useState(null);
  const [busy, setBusy] = useState(false);
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value });
  const submit = async (e) => {
    e.preventDefault();
    setBusy(true); setError(null);
    try { await onSubmit(form); } catch (err) { setError(err); } finally { setBusy(false); }
  };
  return (
    <form onSubmit={submit}>
      <ErrorAlert error={error} />
      <div className="field"><label>Mavzu</label><input required minLength={5} maxLength={150} value={form.title} onChange={set('title')} placeholder="Masalan: Printer chop etmayapti" /></div>
      <div className="grid-2">
        <div className="field"><label>Toifa</label><select value={form.category} onChange={set('category')}>{Object.entries(CATEGORY).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></div>
        <div className="field"><label>Muhimlik</label><select value={form.priority} onChange={set('priority')}>{Object.entries(PRIORITY).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select></div>
      </div>
      <div className="field"><label>Batafsil tavsif</label><textarea required minLength={10} maxLength={5000} rows={7} value={form.description} onChange={set('description')} placeholder="Muammo qachon boshlandi, qaysi qurilmada, qanday xato chiqyapti…" /></div>
      <button className="btn" disabled={busy}>{busy ? 'Saqlanmoqda…' : submitLabel}</button>
    </form>
  );
}

export function TicketNew() {
  const navigate = useNavigate();
  const toast = useToast();
  return (
    <>
      <PageHead title="Yangi tiket" sub="Muammoni aniq tasvirlang — texnik tezroq yordam beradi." />
      <div className="card" style={{ maxWidth: 760 }}><div className="card-body">
        <TicketForm submitLabel="Tiketni yuborish" onSubmit={async (f) => { const r = await post('/tickets', f); toast(`Tiket #${r.id} yaratildi`); navigate(`/tickets/${r.id}`); }} />
      </div></div>
    </>
  );
}

export function TicketDetail() {
  const { id } = useParams();
  const toast = useToast();
  const { data, loading, error, reload } = useLoad(() => get(`/tickets/${id}`), [id]);
  const [modal, setModal] = useState(null);
  const [comment, setComment] = useState('');
  const [actionError, setActionError] = useState(null);

  if (loading) return <Loading />;
  if (error) {
    return (
      <div className="card"><div className="empty">
        <div className="big">{error.status === 403 ? '🚫' : '🔍'}</div>
        <h2>{error.status === 403 ? "Ruxsat yo'q" : 'Topilmadi'}</h2>
        <p>{error.message}{error.status === 403 && ' Bu urinish audit jurnaliga yozildi.'}</p>
        <Link className="btn secondary" to="/tickets">← Tiketlarga qaytish</Link>
      </div></div>
    );
  }
  const { ticket: t, creator, assignee, comments, allowed, technicians } = data;
  const act = async (fn, msg) => {
    setActionError(null);
    try { await fn(); toast(msg); setModal(null); await reload(); } catch (e) { setActionError(e); setModal(null); }
  };

  return (
    <>
      <div className="small" style={{ marginBottom: '.6rem' }}><Link to="/tickets">← Tiketlar</Link></div>
      <PageHead title={<><span className="muted mono" style={{ fontWeight: 500 }}>#{t.id}</span> {t.title}</>}>
        <StatusBadge s={t.status} />
      </PageHead>
      <ErrorAlert error={actionError} />
      <div className="ticket-grid">
        <div className="stack">
          <div className="card"><div className="card-body">
            <h3 style={{ marginBottom: '.7rem' }}>Tavsif</h3>
            <div className="description">{t.description}</div>
            {t.status === 'closed' && t.resolution && (
              <div className="resolution" style={{ marginTop: '1.2rem' }}><b>✅ Yechim</b><div className="description">{t.resolution}</div><div className="small muted">{fmt(t.closed_at)}</div></div>
            )}
          </div></div>

          <div className="card">
            <div className="card-head"><h3>Izohlar ({comments.length})</h3></div>
            <div className="card-body">
              <div className="timeline">
                {comments.length === 0 && <p className="muted">Hali izoh yo'q.</p>}
                {comments.map((c) => (
                  <div className="comment" key={c.id}>
                    <div className="avatar">{initials(c.author_name)}</div>
                    <div className="bubble">
                      <header><b>{c.author_name}</b><span className="muted small">{fmt(c.created_at)}</span>
                        {c.impersonator_name && <span className="imp-tag" title="Impersonation orqali yozilgan">👤 {c.impersonator_name} tomonidan</span>}</header>
                      <p>{c.body}</p>
                    </div>
                  </div>
                ))}
              </div>
              {allowed.comment && (
                <form style={{ marginTop: '1.2rem' }} onSubmit={(e) => { e.preventDefault(); act(() => post(`/tickets/${t.id}/comments`, { body: comment }).then(() => setComment('')), 'Izoh qo\'shildi'); }}>
                  <textarea required maxLength={3000} rows={3} value={comment} onChange={(e) => setComment(e.target.value)} placeholder="Izoh yozing…" style={{ minHeight: 80 }} />
                  <div className="row" style={{ justifyContent: 'flex-end', marginTop: '.6rem' }}><button className="btn sm">Yuborish</button></div>
                </form>
              )}
            </div>
          </div>
        </div>

        <div className="stack">
          <div className="card"><div className="card-body">
            <dl className="meta-list" style={{ margin: 0 }}>
              <div><dt>Holat</dt><dd><StatusBadge s={t.status} /></dd></div>
              <div><dt>Muhimlik</dt><dd><PriorityBadge p={t.priority} /></dd></div>
              <div><dt>Toifa</dt><dd>{CATEGORY[t.category]}</dd></div>
              <div><dt>Muallif</dt><dd>{creator?.displayName}</dd></div>
              <div><dt>Ijrochi</dt><dd>{assignee?.displayName || <span className="muted">Biriktirilmagan</span>}</dd></div>
              <div><dt>Yaratilgan</dt><dd className="small">{fmt(t.created_at)}</dd></div>
              <div><dt>Yangilangan</dt><dd className="small">{fmt(t.updated_at)}</dd></div>
            </dl>
          </div></div>

          {(allowed.start || allowed.close || allowed.assign || allowed.edit || allowed.cancel) && (
            <div className="card"><div className="card-body stack">
              <h3>Amallar</h3>
              {allowed.start && <button className="btn secondary block" onClick={() => act(() => post(`/tickets/${t.id}/start`), 'Tiket jarayonga olindi')}>▶ Ishni boshlash</button>}
              {allowed.close && <button className="btn success block" onClick={() => setModal('close')}>✔ Tiketni yopish</button>}
              {allowed.assign && <button className="btn secondary block" onClick={() => setModal('assign')}>👤 Texnikka biriktirish</button>}
              {allowed.edit && <button className="btn secondary block" onClick={() => setModal('edit')}>✏️ Tahrirlash</button>}
              {allowed.cancel && <button className="btn ghost block" style={{ color: 'var(--danger)' }} onClick={() => setModal('cancel')}>Bekor qilish</button>}
            </div></div>
          )}
          {t.assignee_id && !allowed.close && ['open', 'in_progress'].includes(t.status) && (
            <Alert type="info">ABAC qoidasi: tiketni faqat unga biriktirilgan texnik ({assignee?.displayName}) yopa oladi.</Alert>
          )}
        </div>
      </div>

      {modal === 'close' && <CloseModal onClose={() => setModal(null)} onSubmit={(resolution) => act(() => post(`/tickets/${t.id}/close`, { resolution }), 'Tiket yopildi')} />}
      {modal === 'assign' && <AssignModal techs={technicians} current={t.assignee_id} onClose={() => setModal(null)} onSubmit={(assigneeId) => act(() => post(`/tickets/${t.id}/assign`, { assigneeId }), 'Tiket biriktirildi')} />}
      {modal === 'cancel' && (
        <Modal title="Tiketni bekor qilish?" onClose={() => setModal(null)}
          footer={<><button className="btn secondary" onClick={() => setModal(null)}>Yo'q</button><button className="btn danger" onClick={() => act(() => post(`/tickets/${t.id}/cancel`), 'Tiket bekor qilindi')}>Ha, bekor qilish</button></>}>
          <p>Bekor qilingan tiketni qayta ochib bo'lmaydi.</p>
        </Modal>
      )}
      {modal === 'edit' && (
        <Modal title="Tiketni tahrirlash" onClose={() => setModal(null)}>
          <TicketForm submitLabel="Saqlash" initial={{ title: t.title, description: t.description, category: t.category, priority: t.priority }}
            onSubmit={async (f) => { await patch(`/tickets/${t.id}`, f); toast('Saqlandi'); setModal(null); reload(); }} />
        </Modal>
      )}
    </>
  );
}

function CloseModal({ onClose, onSubmit }) {
  const [text, setText] = useState('');
  return (
    <Modal title="Tiketni yopish" onClose={onClose}
      footer={<><button className="btn secondary" onClick={onClose}>Bekor</button><button className="btn success" disabled={text.trim().length < 3} onClick={() => onSubmit(text)}>Yopish</button></>}>
      <div className="field"><label>Yechim (nima qilindi?)</label><textarea autoFocus value={text} onChange={(e) => setText(e.target.value)} maxLength={2000} /></div>
    </Modal>
  );
}

function AssignModal({ techs, current, onClose, onSubmit }) {
  const [sel, setSel] = useState(current || techs[0]?.id || '');
  return (
    <Modal title="Texnikka biriktirish" onClose={onClose}
      footer={<><button className="btn secondary" onClick={onClose}>Bekor</button><button className="btn" disabled={!sel} onClick={() => onSubmit(Number(sel))}>Biriktirish</button></>}>
      <div className="field"><label>Texnik</label>
        <select value={sel} onChange={(e) => setSel(e.target.value)}>{techs.map((u) => <option key={u.id} value={u.id}>{u.displayName} ({u.email})</option>)}</select>
      </div>
    </Modal>
  );
}
