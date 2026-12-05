import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { BrowserRouter, Link, Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider, RequireAuth, useAuth } from './auth';
import Layout from './Layout';
import Account from './pages/Account';
import { AdminAudit, AdminSessions, AdminUser, AdminUsers } from './pages/Admin';
import { ForgotPasswordPage, LinkGooglePage, LoginPage, ResetPasswordPage, TwoFactorPage, VerifyEmailPage } from './pages/AuthPages';
import Dashboard from './pages/Dashboard';
import { TicketDetail, TicketList, TicketNew } from './pages/Tickets';
import { ToastProvider } from './ui';
import './styles.css';

// UI darajasidagi yashirish faqat qulaylik uchun — haqiqiy tekshiruv har doim serverda (C2)
function Guard({ perm, children }) {
  const { can } = useAuth();
  if (!can(perm)) {
    return <div className="card"><div className="empty"><div className="big">🚫</div><h2>Ruxsat yo'q</h2><p>Bu bo'lim sizning rolingiz uchun mavjud emas.</p><Link className="btn secondary" to="/dashboard">Bosh sahifa</Link></div></div>;
  }
  return children;
}

function NotFound() {
  return <div className="center-card"><div className="card" style={{ textAlign: 'center' }}><div style={{ fontSize: '3rem' }}>🧭</div><h2>Sahifa topilmadi</h2><p className="muted">Bunday manzil mavjud emas.</p><Link className="btn" to="/">Bosh sahifa</Link></div></div>;
}

createRoot(document.getElementById('root')).render(
  <StrictMode>
    <BrowserRouter>
      <ToastProvider>
        <AuthProvider>
          <Routes>
            <Route path="/login" element={<LoginPage />} />
            <Route path="/register" element={<Navigate to="/login?tab=register" replace />} />
            <Route path="/login/2fa" element={<TwoFactorPage />} />
            <Route path="/verify-email" element={<VerifyEmailPage />} />
            <Route path="/forgot-password" element={<ForgotPasswordPage />} />
            <Route path="/reset-password" element={<ResetPasswordPage />} />
            <Route path="/link-google" element={<LinkGooglePage />} />
            <Route element={<RequireAuth><Layout /></RequireAuth>}>
              <Route path="/" element={<Navigate to="/dashboard" replace />} />
              <Route path="/dashboard" element={<Dashboard />} />
              <Route path="/tickets" element={<TicketList />} />
              <Route path="/tickets/new" element={<Guard perm="ticket:create"><TicketNew /></Guard>} />
              <Route path="/tickets/:id" element={<TicketDetail />} />
              <Route path="/account" element={<Account />} />
              <Route path="/admin/users" element={<Guard perm="admin:users:read"><AdminUsers /></Guard>} />
              <Route path="/admin/users/:id" element={<Guard perm="admin:users:read"><AdminUser /></Guard>} />
              <Route path="/admin/sessions" element={<Guard perm="admin:sessions:manage"><AdminSessions /></Guard>} />
              <Route path="/admin/audit" element={<Guard perm="admin:audit:read"><AdminAudit /></Guard>} />
            </Route>
            <Route path="*" element={<NotFound />} />
          </Routes>
        </AuthProvider>
      </ToastProvider>
    </BrowserRouter>
  </StrictMode>,
);
