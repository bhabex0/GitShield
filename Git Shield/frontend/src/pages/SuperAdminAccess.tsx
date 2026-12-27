import { useMemo, useState } from 'react';
import { KeyRound, Plus, RefreshCw, ShieldCheck, Trash2, UserCog, Users as UsersIcon } from 'lucide-react';
import { toast } from 'react-hot-toast';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';

interface RbacFeature {
  key: string;
  label: string;
  category: string;
  description?: string;
  default_roles?: string[];
  enabled?: boolean;
}

interface RbacUser {
  id: string;
  username: string;
  name?: string;
  email?: string;
  role: string;
  role_label?: string;
  status: string;
  features: string[];
  restrictions: string[];
  granted_features?: string[];
  effective_features?: Record<string, boolean>;
  last_login?: string | null;
  source?: string;
}

interface RbacRole {
  key: string;
  label: string;
  level: number;
  description?: string;
  user_count?: number;
  default_features?: string[];
}

type GrantMode = 'inherit' | 'allow' | 'deny';

const ROLE_OPTIONS: Array<{ value: string; label: string }> = [
  { value: 'viewer', label: 'Viewer - read only' },
  { value: 'analyst', label: 'Analyst - triage, scans, policy' },
  { value: 'editor', label: 'Editor - alias of analyst' },
  { value: 'admin', label: 'Admin - full control' },
  { value: 'api', label: 'API service - read only' },
];

export function SuperAdminAccess({ isAdmin }: { isAdmin: boolean }) {
  const { data: usersPayload, loading: usersLoading, error: usersError, reload: reloadUsers } = useApiData(
    () => (isAdmin ? api.getRbacUsers() : Promise.resolve({ users: [] })),
    [isAdmin]
  );
  const { data: featurePayload, reload: reloadFeatures } = useApiData(
    () => (isAdmin ? api.getRbacFeatures() : Promise.resolve({ features: [] })),
    [isAdmin]
  );
  const { data: rolePayload } = useApiData(
    () => (isAdmin ? api.getRbacRoles() : Promise.resolve({ roles: [] })),
    [isAdmin]
  );

  const [tab, setTab] = useState<'features' | 'users'>('users');
  const [username, setUsername] = useState('');
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [role, setRole] = useState('viewer');
  const [grants, setGrants] = useState<Record<string, GrantMode>>({});
  const [editing, setEditing] = useState<string | null>(null);
  const [issuedToken, setIssuedToken] = useState('');
  const [busy, setBusy] = useState(false);

  const users: RbacUser[] = usersPayload?.users || [];
  const features: RbacFeature[] = featurePayload?.features || [];
  const roles: RbacRole[] = rolePayload?.roles || [];

  const grouped = useMemo(() => {
    const map = new Map<string, RbacFeature[]>();
    features.forEach((feature) => {
      const list = map.get(feature.category) || [];
      list.push(feature);
      map.set(feature.category, list);
    });
    return Array.from(map.entries());
  }, [features]);

  const resetForm = () => {
    setEditing(null);
    setUsername('');
    setName('');
    setEmail('');
    setRole('viewer');
    setGrants({});
  };

  const editUser = (user: RbacUser) => {
    setEditing(user.id);
    setUsername(user.username);
    setName(user.name || '');
    setEmail(user.email || '');
    setRole(user.role);
    const next: Record<string, GrantMode> = {};
    features.forEach((feature) => {
      if ((user.restrictions || []).includes(feature.key)) next[feature.key] = 'deny';
      else if ((user.features || []).includes(feature.key)) next[feature.key] = 'allow';
      else next[feature.key] = 'inherit';
    });
    setGrants(next);
  };

  const save = async () => {
    if (!username.trim()) {
      toast.error('Username is required');
      return;
    }
    const allowed = Object.keys(grants).filter((key) => grants[key] === 'allow');
    const denied = Object.keys(grants).filter((key) => grants[key] === 'deny');
    setBusy(true);
    try {
      const payload = { username: username.trim(), name: name.trim(), email: email.trim(), role, features: allowed, restrictions: denied };
      const response = editing
        ? await api.updateRbacUser(editing, payload)
        : await api.createRbacUser(payload);
      if (response?.token) {
        setIssuedToken(response.token);
        toast.success('Token issued - copy it now, it is shown only once');
      } else {
        toast.success('User saved');
      }
      resetForm();
      reloadUsers();
    } catch (err: any) {
      toast.error(err?.message || 'Save failed');
    } finally {
      setBusy(false);
    }
  };

  const rotate = async (id: string) => {
    if (!window.confirm('Issue a new token? The previous token stops working.')) return;
    try {
      const response = await api.rotateRbacToken(id);
      if (response?.token) {
        setIssuedToken(response.token);
        toast.success('New token issued - copy it now');
      }
      reloadUsers();
    } catch (err: any) {
      toast.error(err?.message || 'Token rotation failed');
    }
  };

  const toggleStatus = async (user: RbacUser) => {
    const next = user.status === 'active' ? 'disabled' : 'active';
    try {
      await api.updateRbacUser(user.id, { status: next });
      toast.success(`User ${next}`);
      reloadUsers();
    } catch (err: any) {
      toast.error(err?.message || 'Update failed');
    }
  };

  const remove = async (id: string) => {
    if (!window.confirm('Delete this user permanently? The account and its token stop working immediately.')) return;
    try {
      await api.deleteRbacUser(id, true);
      toast.success('User deleted');
      reloadUsers();
    } catch (err: any) {
      toast.error(err?.message || 'Delete failed');
    }
  };

  const toggleFeature = async (feature: RbacFeature) => {
    try {
      await api.setFeatureEnabled(feature.key, feature.enabled === false);
      toast.success(`Feature ${feature.enabled === false ? 'enabled' : 'disabled'}`);
      reloadFeatures();
    } catch (err: any) {
      toast.error(err?.message || 'Update failed');
    }
  };

  return (
    <div className="space-y-2">
      <div className="flex items-center gap-1.5 flex-wrap">
        <button
          className={`btn-secondary !text-[10px] !px-2 !py-0.5 ${tab === 'users' ? '!border-primary-500 !text-primary-400' : ''}`}
          onClick={() => setTab('users')}
        >
          <UsersIcon className="w-3 h-3 mr-1 inline" /> Users & roles
        </button>
        <button
          className={`btn-secondary !text-[10px] !px-2 !py-0.5 ${tab === 'features' ? '!border-primary-500 !text-primary-400' : ''}`}
          onClick={() => setTab('features')}
        >
          <ShieldCheck className="w-3 h-3 mr-1 inline" /> Features
        </button>
        <button className="btn-secondary !text-[10px] !px-2 !py-0.5 ml-auto" onClick={() => { reloadUsers(); reloadFeatures(); }}>
          <RefreshCw className="w-3 h-3 mr-1 inline" /> Refresh
        </button>
      </div>

      {tab === 'users' && (
        <div className="space-y-2">
          {issuedToken && (
            <div className="card p-2 border border-green-500/30 bg-green-500/10 text-[10.5px]">
              <p className="text-green-400 font-semibold text-[11px]">Token issued (shown once)</p>
              <p className="font-mono text-[10px] break-all text-green-300 mt-0.5">{issuedToken}</p>
              <button className="btn-secondary !text-[10px] !px-2 !py-0.5 mt-1" onClick={() => setIssuedToken('')}>Hide</button>
            </div>
          )}

          {isAdmin ? (
            <div className="card p-2.5 space-y-2">
              <p className="text-[9.5px] text-dark-muted">
                Grants are enforced by the API (reads and writes). A direct port link bypasses only the
                dashboard-level gate - the API rules still apply.
              </p>
              <p className="text-[11px] font-semibold text-dark-text">
                {editing ? `Edit ${username}` : 'Create user'}
              </p>
              <div className="grid grid-cols-2 md:grid-cols-4 gap-1.5">
                <label className="text-[9px] uppercase tracking-wider text-dark-muted">
                  Username
                  <input className="input !text-[10px] mt-0.5" value={username} onChange={(e) => setUsername(e.target.value)} />
                </label>
                <label className="text-[9px] uppercase tracking-wider text-dark-muted">
                  Name
                  <input className="input !text-[10px] mt-0.5" value={name} onChange={(e) => setName(e.target.value)} />
                </label>
                <label className="text-[9px] uppercase tracking-wider text-dark-muted">
                  Email
                  <input className="input !text-[10px] mt-0.5" value={email} onChange={(e) => setEmail(e.target.value)} />
                </label>
                <label className="text-[9px] uppercase tracking-wider text-dark-muted">
                  Role
                  <select className="input !text-[10px] mt-0.5" value={role} onChange={(e) => setRole(e.target.value)}>
                    {ROLE_OPTIONS.map((option) => (
                      <option key={option.value} value={option.value}>{option.label}</option>
                    ))}
                  </select>
                </label>
              </div>

              <div className="text-[9px] uppercase tracking-wider text-dark-muted">
                Feature grants <span className="normal-case">inherit = role default, allow = extra, deny = removed</span>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-1 max-h-52 overflow-auto pr-1">
                {features.map((feature) => (
                  <div key={feature.key} className="flex items-center gap-1.5 border border-dark-border rounded px-1.5 py-1">
                    <div className="min-w-0 flex-1">
                      <p className="text-[10px] text-dark-text truncate" title={feature.description}>{feature.label}</p>
                      <p className="text-[9px] font-mono text-dark-muted truncate">{feature.key}</p>
                    </div>
                    <select
                      className="input !text-[9.5px] !py-0.5 w-16"
                      aria-label={`Access mode for ${feature.label}`}
                      value={grants[feature.key] || 'inherit'}
                      onChange={(e) => setGrants({ ...grants, [feature.key]: e.target.value as GrantMode })}
                    >
                      <option value="inherit">inherit</option>
                      <option value="allow">allow</option>
                      <option value="deny">deny</option>
                    </select>
                  </div>
                ))}
              </div>

              <div className="flex gap-1.5">
                <button className="btn-primary !text-[10px] !px-2 !py-0.5" disabled={busy} onClick={save}>
                  <Plus className="w-3 h-3 mr-1 inline" /> {editing ? 'Save changes' : 'Create user'}
                </button>
                {editing && (
                  <button className="btn-secondary !text-[10px] !px-2 !py-0.5" onClick={resetForm}>Cancel</button>
                )}
              </div>
            </div>
          ) : (
            <p className="text-[10.5px] text-dark-muted">User management needs the admin role.</p>
          )}

          {usersError && <p className="text-[10.5px] text-red-400">{usersError}</p>}

          <div className="card overflow-x-auto">
            <table className="w-full text-[10.5px]">
              <thead>
                <tr className="text-[9px] uppercase tracking-wider text-dark-muted">
                  <th className="text-left px-2 py-1.5">User</th>
                  <th className="text-left px-2 py-1.5">Role</th>
                  <th className="text-left px-2 py-1.5">Status</th>
                  <th className="text-left px-2 py-1.5">Features</th>
                  <th className="text-left px-2 py-1.5">Actions</th>
                </tr>
              </thead>
              <tbody>
                {usersLoading && (
                  <tr><td colSpan={5} className="px-2 py-2 text-dark-muted">Loading users...</td></tr>
                )}
                {!usersLoading && users.length === 0 && (
                  <tr><td colSpan={5} className="px-2 py-2 text-dark-muted">No users yet.</td></tr>
                )}
                {users.map((user) => {
                  const overrides = [
                    ...(user.features || []).map((key) => ({ key, mode: 'allow' as GrantMode })),
                    ...(user.restrictions || []).map((key) => ({ key, mode: 'deny' as GrantMode })),
                  ];
                  const effective = Object.values(user.effective_features || {}).filter(Boolean).length;
                  return (
                    <tr key={user.id} className="border-t border-dark-border/60">
                      <td className="px-2 py-1.5">
                        <p className="text-dark-text font-semibold">{user.name || user.username}</p>
                        <p className="text-[9px] font-mono text-dark-muted">{user.username}{user.email ? ` - ${user.email}` : ''}</p>
                      </td>
                      <td className="px-2 py-1.5 text-dark-text">{user.role_label || user.role}</td>
                      <td className="px-2 py-1.5">
                        <span className={`badge ${user.status === 'active' ? 'badge-low' : 'badge-info'}`}>{user.status}</span>
                      </td>
                      <td className="px-2 py-1.5">
                        <div className="flex flex-wrap gap-1">
                          {overrides.slice(0, 4).map((item) => (
                            <span key={`${item.mode}-${item.key}`} className={`text-[9px] font-mono px-1 py-0.5 rounded border ${item.mode === 'deny' ? 'text-red-400 border-red-500/30' : 'text-green-400 border-green-500/30'}`}>
                              {item.mode === 'deny' ? `-${item.key}` : item.key}
                            </span>
                          ))}
                          {overrides.length > 4 && <span className="text-[9px] text-dark-muted">+{overrides.length - 4}</span>}
                        </div>
                        <p className="text-[9px] text-dark-muted">{effective} feature(s) effective</p>
                      </td>
                      <td className="px-2 py-1.5">
                        <div className="flex gap-1 flex-wrap">
                          <button className="btn-secondary !text-[9.5px] !px-1.5 !py-0.5" onClick={() => editUser(user)}>
                            <UserCog className="w-3 h-3 mr-0.5 inline" /> Edit
                          </button>
                          <button className="btn-secondary !text-[9.5px] !px-1.5 !py-0.5" onClick={() => rotate(user.id)}>
                            <KeyRound className="w-3 h-3 mr-0.5 inline" /> Token
                          </button>
                          <button className="btn-secondary !text-[9.5px] !px-1.5 !py-0.5" onClick={() => toggleStatus(user)}>
                            {user.status === 'active' ? 'Disable' : 'Enable'}
                          </button>
                          <button className="btn-secondary !text-[9.5px] !px-1.5 !py-0.5 text-red-400" onClick={() => remove(user.id)}>
                            <Trash2 className="w-3 h-3 mr-0.5 inline" /> Delete
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-2">
            {roles.map((item) => (
              <div key={item.key} className="card p-2">
                <p className="text-[11px] font-semibold text-dark-text">{item.label}</p>
                <p className="text-[9.5px] text-dark-muted">{item.description}</p>
                <p className="text-[9px] text-dark-muted mt-1">
                  level {item.level} - {item.user_count ?? 0} user(s) - {(item.default_features || []).length} default feature(s)
                </p>
              </div>
            ))}
          </div>
        </div>
      )}

      {tab === 'features' && (
        <div className="space-y-2">
          <p className="text-[10.5px] text-dark-muted">
            The master switch turns a feature off for every non-admin account. Per-user allow/deny overrides live in the Users tab.
          </p>
          {grouped.map(([category, list]) => (
            <div key={category} className="card overflow-x-auto">
              <p className="text-[9px] uppercase tracking-wider text-dark-muted px-2 py-1.5 border-b border-dark-border">{category}</p>
              <table className="w-full text-[10.5px]">
                <thead>
                  <tr className="text-[9px] uppercase tracking-wider text-dark-muted">
                    <th className="text-left px-2 py-1.5">Feature</th>
                    <th className="text-left px-2 py-1.5">Description</th>
                    <th className="text-left px-2 py-1.5">Role defaults</th>
                    <th className="text-left px-2 py-1.5">Master switch</th>
                  </tr>
                </thead>
                <tbody>
                  {list.map((feature) => (
                    <tr key={feature.key} className="border-t border-dark-border/60">
                      <td className="px-2 py-1.5">
                        <p className="text-dark-text">{feature.label}</p>
                        <p className="text-[9px] font-mono text-dark-muted">{feature.key}</p>
                      </td>
                      <td className="px-2 py-1.5 text-[9.5px] text-dark-muted">{feature.description}</td>
                      <td className="px-2 py-1.5 text-[9.5px] font-mono text-dark-muted">{(feature.default_roles || []).join(', ') || '-'}</td>
                      <td className="px-2 py-1.5">
                        {isAdmin ? (
                          <button
                            className="btn-secondary !text-[9.5px] !px-1.5 !py-0.5"
                            onClick={() => toggleFeature(feature)}
                          >
                            {feature.enabled === false ? 'Off' : 'On'}
                          </button>
                        ) : (
                          <span className={`badge ${feature.enabled === false ? 'badge-info' : 'badge-low'}`}>
                            {feature.enabled === false ? 'off' : 'on'}
                          </span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export default SuperAdminAccess;
