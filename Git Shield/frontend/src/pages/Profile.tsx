import { useAuthStore } from '../store/auth';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { formatDate } from '../types';

export function Profile() {
  const { user } = useAuthStore();
  const { data: fresh } = useApiData(() => api.getCurrentUser(), []);
  const u = fresh || user;

  return (
    <div className="space-y-5 max-w-2xl">
      <div>
        <h1 className="text-2xl font-bold text-dark-text">Profile</h1>
        <p className="text-sm text-dark-muted">Identity resolved from the current bearer token via /api/auth/me.</p>
      </div>

      <div className="card p-6 space-y-4">
        <div className="flex items-center gap-4">
          <div className="w-14 h-14 rounded-full bg-primary-500/20 flex items-center justify-center text-xl font-bold text-primary-400">
            {(u?.name || u?.full_name || u?.username || 'U').slice(0, 1).toUpperCase()}
          </div>
          <div>
            <h2 className="text-lg font-semibold text-dark-text">{u?.full_name || u?.name || u?.username || 'Unknown'}</h2>
            <p className="text-sm text-dark-muted">{u?.username || u?.email || '-'}</p>
          </div>
        </div>

        <div className="grid grid-cols-2 gap-4 text-sm">
          <div><p className="text-dark-muted">Role</p><p className="capitalize text-dark-text">{u?.role || '-'}</p></div>
          <div><p className="text-dark-muted">Email</p><p className="text-dark-text">{u?.email || '-'}</p></div>
          <div><p className="text-dark-muted">User ID</p><p className="text-dark-text">{u?.id ?? '-'}</p></div>
          <div><p className="text-dark-muted">Last login</p><p className="text-dark-text">{u?.last_login ? formatDate(u.last_login) : '-'}</p></div>
          <div>
            <p className="text-dark-muted">Teams</p>
            <p className="text-dark-text">{Array.isArray(u?.teams) && u.teams.length ? u.teams.join(', ') : '-'}</p>
          </div>
          <div><p className="text-dark-muted">Created</p><p className="text-dark-text">{u?.created_at ? formatDate(u.created_at) : '-'}</p></div>
        </div>
      </div>

      <div className="card p-5 text-sm text-dark-muted space-y-2">
        <h2 className="font-semibold text-dark-text">Security model</h2>
        <p>
          GitShield authenticates dashboard requests with API bearer tokens mapped to viewer, analyst, or admin roles.
          Passwords, password changes, and 2FA are not part of this token-only model.
        </p>
      </div>
    </div>
  );
}

export default Profile;
