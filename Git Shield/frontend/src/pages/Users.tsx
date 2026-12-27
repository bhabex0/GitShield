import { useState, FormEvent } from 'react';
import { toast } from 'react-hot-toast';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { useAuthStore, roleAtLeast } from '../store/auth';
import { formatDate } from '../types';

export function Users() {
  const { user } = useAuthStore();
  const canAdmin = roleAtLeast(user?.role, 'analyst');
  const isAdmin = roleAtLeast(user?.role, 'admin');
  const { data, loading, error, reload } = useApiData(() => api.getUsers(), []);
  const { data: offboarded, reload: reloadOffboarded } = useApiData(() => api.getOffboardedUsers(), []);
  const [githubUsername, setGithubUsername] = useState('');
  const [companyUserId, setCompanyUserId] = useState('');
  const [email, setEmail] = useState('');
  const [department, setDepartment] = useState('');
  const [csvText, setCsvText] = useState('');
  const [busy, setBusy] = useState(false);

  const users: any[] = data?.items || [];
  const offboardedUsers: any[] = offboarded?.items || [];

  const addUser = async (e: FormEvent) => {
    e.preventDefault();
    if (!githubUsername.trim()) return;
    setBusy(true);
    try {
      await api.addUser({
        github_username: githubUsername.trim(),
        company_user_id: companyUserId.trim() || undefined,
        email: email.trim() || undefined,
        department: department.trim() || undefined,
      });
      toast.success('Monitored user added');
      setGithubUsername('');
      setCompanyUserId('');
      setEmail('');
      setDepartment('');
      reload();
    } catch {
      // handled
    } finally {
      setBusy(false);
    }
  };

  const importCsv = async () => {
    if (!csvText.trim()) return;
    setBusy(true);
    try {
      const res = await api.importUsersCsv(csvText);
      toast.success(`Imported ${res?.imported ?? res?.count ?? 0} user(s)`);
      setCsvText('');
      reload();
    } catch {
      // handled
    } finally {
      setBusy(false);
    }
  };

  const offboard = async (id: number) => {
    try {
      await api.offboardUser(id, 'offboard');
      toast.success('User offboarded');
      reload();
      reloadOffboarded();
    } catch {
      // handled
    }
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold text-dark-text">Users & Teams</h1>
        <p className="text-sm text-dark-muted">
          Monitored GitHub identities whose repositories are scanned. Dashboard RBAC users are managed server-side via tokens.
        </p>
      </div>

      {error && <div className="p-3 rounded-lg bg-red-500/10 border border-red-500/20 text-red-400 text-sm">{error}</div>}

      {canAdmin && (
        <div className="grid gap-4 lg:grid-cols-2">
          <form onSubmit={addUser} className="card p-5 space-y-3">
            <h2 className="font-semibold text-dark-text">Add monitored user</h2>
            <input className="input" placeholder="GitHub username *" value={githubUsername} onChange={(e) => setGithubUsername(e.target.value)} aria-label="GitHub username *" />
            <div className="grid grid-cols-2 gap-2">
              <input className="input" placeholder="Company user ID" value={companyUserId} onChange={(e) => setCompanyUserId(e.target.value)} aria-label="Company user ID" />
              <input className="input" placeholder="Department" value={department} onChange={(e) => setDepartment(e.target.value)} aria-label="Department" />
            </div>
            <input className="input" placeholder="Email" value={email} onChange={(e) => setEmail(e.target.value)} aria-label="Email" />
            <button className="btn-primary" disabled={busy || !githubUsername.trim()} type="submit">Add user</button>
          </form>
          <div className="card p-5 space-y-3">
            <h2 className="font-semibold text-dark-text">Import CSV</h2>
            <textarea
              className="input h-28"
              placeholder="github_username,email,department"
              value={csvText}
              onChange={(e) => setCsvText(e.target.value)} aria-label="github_username,email,department" />
            <button className="btn-primary" disabled={busy || !csvText.trim()} onClick={importCsv} type="button">Import users</button>
          </div>
        </div>
      )}

      <div className="table-container">
        <table className="table">
          <thead>
            <tr>
              <th>GitHub user</th>
              <th>Company ID</th>
              <th>Email</th>
              <th>Department</th>
              <th>Status</th>
              <th>Findings</th>
              <th>Approved</th>
              {isAdmin && <th>Actions</th>}
            </tr>
          </thead>
          <tbody>
            {loading && users.length === 0 ? (
              <tr><td colSpan={8} className="py-8 text-center text-dark-muted">Loading users...</td></tr>
            ) : users.length === 0 ? (
              <tr><td colSpan={8} className="py-8 text-center text-dark-muted">No monitored users.</td></tr>
            ) : (
              users.map((u) => (
                <tr key={u.id}>
                  <td><span className="text-dark-text">{u.github_username}</span></td>
                  <td className="text-dark-muted">{u.company_user_id || '-'}</td>
                  <td className="text-dark-muted">{u.email || '-'}</td>
                  <td className="text-dark-muted">{u.department || '-'}</td>
                  <td className="capitalize">{u.status || '-'}</td>
                  <td>{u.finding_count ?? 0}</td>
                  <td className="text-xs text-dark-muted">{u.approved_at ? formatDate(u.approved_at) : '-'}</td>
                  {isAdmin && (
                    <td>
                      <button className="btn-secondary text-xs" onClick={() => offboard(u.id)}>Offboard</button>
                    </td>
                  )}
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {offboardedUsers.length > 0 && (
        <div className="card p-5">
          <h2 className="font-semibold text-dark-text mb-3">Offboarded users</h2>
          <ul className="space-y-2 text-sm">
            {offboardedUsers.map((u: any) => (
              <li key={u.id} className="flex items-center justify-between">
                <span>{u.github_username} {u.email ? `(${u.email})` : ''}</span>
                {isAdmin && (
                  <button
                    className="btn-secondary text-xs"
                    onClick={async () => {
                      await api.offboardUser(u.id, 'reactivate');
                      toast.success('User reactivated');
                      reload();
                      reloadOffboarded();
                    }}
                  >
                    Reactivate
                  </button>
                )}
              </li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}

export default Users;
