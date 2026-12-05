import { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';
import { get, setCsrf, setUnauthenticatedHandler } from './api';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [state, setState] = useState({ loading: true, user: null, impersonator: null, impersonation: null, googleEnabled: false });
  const navigate = useNavigate();
  const location = useLocation();

  const refresh = useCallback(async () => {
    const d = await get('/auth/me');
    setCsrf(d.csrf);
    setState({ loading: false, user: d.user, impersonator: d.impersonator, impersonation: d.impersonation, googleEnabled: d.googleEnabled, pending2fa: d.pending2fa });
    return d;
  }, []);

  useEffect(() => { refresh().catch(() => setState((s) => ({ ...s, loading: false }))); }, [refresh]);

  // Server 401 qaytarsa (sessiya tugagan/bekor qilingan) — login sahifasiga
  useEffect(() => {
    setUnauthenticatedHandler((body) => {
      setState((s) => ({ ...s, user: null, impersonator: null, impersonation: null }));
      const next = location.pathname + location.search;
      navigate(`/login?next=${encodeURIComponent(next)}${body.expired ? '&expired=1' : ''}`, { replace: true });
    });
  }, [navigate, location]);

  const can = useCallback((p) => Boolean(state.user?.permissions?.includes(p)), [state.user]);
  return <AuthContext.Provider value={{ ...state, refresh, can }}>{children}</AuthContext.Provider>;
}

export const useAuth = () => useContext(AuthContext);

export function RequireAuth({ children }) {
  const { loading, user } = useAuth();
  const location = useLocation();
  if (loading) return <div className="page-loading"><span className="spinner" /></div>;
  if (!user) return <Navigate to={`/login?next=${encodeURIComponent(location.pathname + location.search)}`} replace />;
  return children;
}
