import { useState } from 'react';
import type { FormEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import { AlertCircle, CheckCircle, Eye, EyeOff, Moon, Monitor, Sun } from 'lucide-react';
import { useAuthStore } from '../store/auth';
import { useThemeStore } from '../store/theme';

const DEMO_TOKENS: Record<'admin' | 'analyst' | 'viewer', string> = {
  admin: 'irm-admin-token',
  analyst: 'irm-analyst-token',
  viewer: 'irm-viewer-token',
};

export function Login() {
  const navigate = useNavigate();
  const { login } = useAuthStore();
  const { theme, toggleTheme } = useThemeStore();
  const [username, setUsername] = useState('');
  const [credential, setCredential] = useState('');
  const [showCredential, setShowCredential] = useState(false);
  const [error, setError] = useState('');
  const [isLoading, setIsLoading] = useState(false);

  function safeNext() {
    try {
      const value = new URLSearchParams(window.location.search).get('next') || '';
      if (!value.startsWith('/')) return '';
      if (value.startsWith('//') || value.includes('\\')) return '';
      return value;
    } catch {
      return '';
    }
  }

  function destinationForRole(role?: string) {
    const normalized = String(role || 'viewer').toLowerCase();
    if (normalized === 'admin') return '/super-admin-dashboard';
    if (normalized === 'analyst') return '/Analyst-dashboard';
    return '/viewer-dashboard';
  }

  const submit = async (user: string, token: string) => {
    setError('');
    if (!token.trim()) {
      setError('An API bearer token is required. GitShield does not use password logins.');
      return;
    }
    setIsLoading(true);
    try {
      await login(user.trim() || 'token', token.trim());
      try {
        localStorage.setItem('gitshield-token', token.trim());
        localStorage.setItem('glm_token', token.trim());
      } catch { /* storage may be disabled */ }
      const role = useAuthStore.getState().user?.role;
      let dest = safeNext() || destinationForRole(role);
      if (dest.startsWith('/super-admin-dashboard') && role !== 'admin') dest = destinationForRole(role);
      navigate(dest, { replace: true });
    } catch (err: any) {
      setError(err?.message || 'Invalid bearer token');
    } finally {
      setIsLoading(false);
    }
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    await submit(username, credential);
  };

  const handleDemoLogin = async (role: 'admin' | 'analyst' | 'viewer') => {
    setCredential(DEMO_TOKENS[role]);
    setUsername(`demo-${role}`);
    await submit(`demo-${role}`, DEMO_TOKENS[role]);
  };

  return (
    <div className="min-h-screen flex">
      <div className="hidden lg:flex lg:w-1/2 bg-gradient-to-br from-primary-600 via-primary-700 to-primary-900 p-12 flex-col items-center justify-center relative overflow-hidden">
        <div className="relative z-10 max-w-xl">
          <div className="flex items-center gap-3 mb-8">
            <svg className="w-12 h-12 text-white" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
              <path d="M9 12l2 2 4-4" />
            </svg>
            <span className="text-3xl font-bold text-white">GitShield</span>
          </div>
          <h1 className="text-4xl lg:text-5xl font-bold text-white mb-6 leading-tight">
            Enterprise Data Leakage
            <br />
            Monitoring Platform
          </h1>
          <p className="text-xl text-primary-100 mb-10 max-w-lg leading-relaxed">
            Detect secrets, vulnerabilities, and compliance violations across repositories,
            containers, cloud configuration, and AI usage.
          </p>
          <div className="flex flex-wrap gap-4">
            {['Secret Detection', 'Compliance Reports', 'RBAC & Audit', 'Enterprise Suite'].map((label) => (
              <div key={label} className="flex items-center gap-3 p-4 bg-white/10 rounded-xl backdrop-blur-sm border border-white/10">
                <CheckCircle className="w-5 h-5 text-green-400" />
                <span className="text-white">{label}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="flex-1 flex items-center justify-center p-8 lg:p-12">
        <div className="w-full max-w-md">
          <div className="flex items-center justify-between mb-8">
            <h2 className="text-2xl font-bold text-dark-text">Sign in</h2>
            <button
              onClick={toggleTheme}
              className="p-2 rounded-lg hover:bg-dark-border transition-colors"
              aria-label="Toggle theme"
            >
              {theme === 'dark' ? (
                <Sun className="w-5 h-5 text-yellow-400" />
              ) : theme === 'light' ? (
                <Moon className="w-5 h-5 text-blue-400" />
              ) : (
                <Monitor className="w-5 h-5 text-dark-muted" />
              )}
            </button>
          </div>

          <form onSubmit={handleSubmit} className="space-y-5">
            {error && (
              <div className="flex items-center gap-2 p-3 bg-red-500/10 border border-red-500/20 rounded-lg text-red-400 text-sm">
                <AlertCircle className="w-5 h-5 flex-shrink-0" />
                <span>{error}</span>
              </div>
            )}

            <div>
              <label htmlFor="username" className="label">
                Username (optional)
              </label>
              <input
                id="username"
                type="text"
                className="input"
                placeholder="your.username"
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)} />
            </div>

            <div>
              <label htmlFor="credential" className="label">
                API bearer token
              </label>
              <div className="relative">
                <input
                  id="credential"
                  type={showCredential ? 'text' : 'password'}
                  className="input pr-10"
                  placeholder="Paste your GitShield bearer token"
                  autoComplete="current-password"
                  value={credential}
                  onChange={(e) => setCredential(e.target.value)}
                  required />
                <button
                  type="button"
                  onClick={() => setShowCredential((v) => !v)}
                  className="absolute right-3 top-1/2 -translate-y-1/2 w-6 h-6 flex items-center justify-center text-dark-muted hover:text-dark-text"
                  aria-label={showCredential ? 'Hide token' : 'Show token'}
                >
                  {showCredential ? <EyeOff className="w-5 h-5" /> : <Eye className="w-5 h-5" />}
                </button>
              </div>
              <p className="text-xs text-dark-muted mt-1">
                GitShield is token-based. The token is validated against the RBAC resolver and never stored in plaintext server-side.
              </p>
            </div>

            <button type="submit" className="btn-primary w-full" disabled={isLoading}>
              {isLoading ? 'Signing in...' : 'Sign in'}
            </button>
          </form>

          <div className="mt-6 pt-6 border-t border-dark-border">
            <p className="text-sm text-dark-muted mb-3">Company sign-in</p>
            <div className="grid grid-cols-1 gap-2">
              <button type="button" className="btn-secondary w-full" disabled={isLoading} onClick={async () => {
                try {
                  const next = safeNext() || destinationForRole('viewer');
                  const res = await fetch('/api/auth/sso/microsoft/start?next=' + encodeURIComponent(next), { credentials: 'same-origin' });
                  const data = await res.json().catch(() => ({} as any));
                  if (!res.ok) throw new Error((data as any).detail || (data as any).message || 'Microsoft SSO is not configured.');
                  if ((data as any).url) { window.location.href = (data as any).url; return; }
                  throw new Error('Microsoft SSO is not configured.');
                } catch (e: any) { setError(e?.message || 'Microsoft SSO is not configured.'); }
              }}>Sign in with Microsoft (Azure AD)</button>
              <button type="button" className="btn-secondary w-full" disabled={isLoading} onClick={async () => {
                try {
                  const next = safeNext() || destinationForRole('viewer');
                  const res = await fetch('/api/auth/sso/github/start?next=' + encodeURIComponent(next), { credentials: 'same-origin' });
                  const data = await res.json().catch(() => ({} as any));
                  if (!res.ok) throw new Error((data as any).detail || (data as any).message || 'GitHub SSO is not configured.');
                  if ((data as any).url) { window.location.href = (data as any).url; return; }
                  throw new Error('GitHub SSO is not configured.');
                } catch (e: any) { setError(e?.message || 'GitHub SSO is not configured.'); }
              }}>Sign in with GitHub</button>
              <button type="button" className="btn-secondary w-full" disabled={isLoading} onClick={async () => {
                try {
                  const next = safeNext() || destinationForRole('viewer');
                  const res = await fetch('/api/auth/sso/company/start?next=' + encodeURIComponent(next), { credentials: 'same-origin' });
                  const data = await res.json().catch(() => ({} as any));
                  if (!res.ok) throw new Error((data as any).detail || (data as any).message || 'Company SSO is not configured.');
                  if ((data as any).url) { window.location.href = (data as any).url; return; }
                  throw new Error('Company SSO is not configured.');
                } catch (e: any) { setError(e?.message || 'Company SSO is not configured.'); }
              }}>Sign in with Company SSO</button>
            </div>
            <p className="text-xs text-dark-muted mt-2">SSO is available when configured by Super Admin (Azure AD / OIDC).</p>
          </div>

          <div className="mt-6 pt-6 border-t border-dark-border">
            <p className="text-xs text-dark-muted mb-3">
              Demo mode shortcuts (only when backend runs with <code>DEMO_MODE=true</code>):
            </p>
            <div className="grid grid-cols-3 gap-2">
              {(['admin', 'analyst', 'viewer'] as const).map((role) => (
                <button
                  key={role}
                  type="button"
                  onClick={() => handleDemoLogin(role)}
                  disabled={isLoading}
                  className="btn-secondary text-xs capitalize"
                >
                  {role}
                </button>
              ))}
            </div>
            <p className="text-xs text-dark-muted mt-3">Accounts are created by Super Admin only (RBAC).</p>
          </div>
        </div>
      </div>
    </div>
  );
}

export default Login;
