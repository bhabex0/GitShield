import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { Plus, Search, Filter, ChevronDown, Clock, CheckCircle, AlertCircle, AlertTriangle, X, MoreVertical, Download, Eye, Edit, Trash2, Flag, Share2, RefreshCw, Mail, Shield, UserPlus, UserMinus, Shield as ShieldIcon } from 'lucide-react';
import { formatRelativeTime } from '../types';
import { api } from '../api/client';
import { DataTable } from '../components/DataTable';
import { LoadingSpinner } from '../components/LoadingSpinner';
import { toast } from 'react-hot-toast';
import { useState, useMemo } from 'react';
import { useNavigate } from 'react-router-dom';

const COLUMNS = [
  { key: 'username', header: 'Username', minWidth: '160px' },
  { key: 'email', header: 'Email', minWidth: '200px' },
  { key: 'full_name', header: 'Full Name', minWidth: '160px' },
  { key: 'role', header: 'Role', width: '120px' },
  { key: 'department', header: 'Department', width: '140px' },
  { key: 'status', header: 'Status', width: '120px' },
  { key: 'github_username', header: 'GitHub', width: '140px' },
  { key: 'last_active', header: 'Last Active', width: '160px', align: 'right' },
  { key: 'actions', header: '', width: '80px' },
];

const STATUS_COLORS = {
  active: 'bg-green-500/20 text-green-300 border-green-500/30',
  inactive: 'bg-gray-500/20 text-gray-400 border-gray-500/30',
  pending: 'bg-yellow-500/20 text-yellow-300 border-yellow-500/30',
  offboarded: 'bg-red-500/20 text-red-300 border-red-500/30',
};

const ROLE_COLORS = {
  admin: 'bg-purple-500/20 text-purple-300 border-purple-500/30',
  analyst: 'bg-blue-500/20 text-blue-300 border-blue-500/30',
  viewer: 'bg-gray-500/20 text-gray-400 border-gray-500/30',
};

export function Users() {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [search, setSearch] = useState('');
  const [filters, setFilters] = useState({
    role: [] as string[],
    status: [] as string[],
    department: [] as string[],
  });
  const [sortConfig, setSortConfig] = useState<{ key: string; direction: 'asc' | 'desc' }>({ key: 'username', direction: 'asc' });

  const { data: usersData, isLoading, error, refetch } = useQuery({
    queryKey: ['users', search, filters],
    queryFn: () => api.get('/users', { params: { search, ...filters, limit: 1000 } }),
    refetchInterval: 30000,
  });

  const updateUser = useMutation({
    mutationFn: ({ id, data }: { id: string; data: any }) => api.patch(`/users/${id}`, data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['users'] });
      toast.success('User updated');
    },
    onError: (error: any) => toast.error(error.message || 'Failed to update user'),
  });

  const inviteUser = useMutation({
    mutationFn: (data: any) => api.post('/users/invite', data),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['users'] });
      toast.success('Invitation sent');
    },
    onError: (error: any) => toast.error(error.message || 'Failed to invite user'),
  });

  const deleteUser = useMutation({
    mutationFn: (id: string) => api.delete(`/users/${id}`),
    onSuccess: () => {
      toast.success('User removed');
    },
    onError: (error: any) => toast.error(error.message || 'Failed to remove user'),
  });

  const filteredUsers = useMemo(() => {
    if (!usersData?.data) return [];
    let results = usersData.data;
    if (search) {
      const s = search.toLowerCase();
      results = results.filter(u =>
        u.username?.toLowerCase().includes(s) ||
        u.email?.toLowerCase().includes(s) ||
        u.full_name?.toLowerCase().includes(s) ||
        u.github_username?.toLowerCase().includes(s)
      );
    }
    if (filters.role.length) {
      results = results.filter(u => filters.role.includes(u.role));
    }
    if (filters.status.length) {
      results = results.filter(u => filters.status.includes(u.status));
    }
    if (filters.department.length) {
      results = results.filter(u => filters.department.includes(u.department));
    }
    return results;
  }, [usersData, search, filters]);

  const getUniqueValues = (key: string) => {
    if (!usersData?.data) return [];
    const values = new Set(usersData.data.map(u => u[key]).filter(Boolean));
    return Array.from(values).sort();
  };

  const handleRoleChange = (id: string, role: string) => {
    updateUser.mutate({ id, data: { role } });
  };

  const handleStatusChange = (id: string, status: string) => {
    updateUser.mutate({ id, data: { status } });
  };

  const handleDelete = (id: string) => {
    if (confirm('Are you sure you want to remove this user?')) {
      deleteUser.mutate(id);
    }
  };

  if (error) {
    return (
      <div className="card p-6 text-center">
        <span className="text-red-400 text-lg mb-4 block">⚠</span>
        <h3 className="text-lg font-medium text-dark-text mb-2">Failed to load users</h3>
        <p className="text-dark-muted mb-4">{error.message}</p>
        <button onClick={() => refetch()} className="btn-primary">Retry</button>
      </div>
    );
  }

  return (
    <div className="h-full flex flex-col">
      {/* Toolbar */}
      <div className="flex flex-col lg:flex-row lg:items-center gap-4 mb-6 p-4 bg-dark-card border border-dark-border rounded-xl">
        <div className="flex-1">
          <div className="relative max-w-md">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-5 h-5 text-dark-muted" />
            <input
              type="search"
              placeholder="Search users... (⌘K)"
              value={search}
              onChange={e => setSearch(e.target.value)}
              className="input pl-10 w-full" aria-label="Search users" />
            <kbd className="absolute right-3 top-1/2 -translate-y-1/2 px-2 py-0.5 text-xs bg-dark-border text-dark-muted rounded">⌘K</kbd>
          </div>
        </div>
        <div className="flex items-center gap-2">
          <button className="btn-primary" onClick={() => navigate('/users/invite')}>
            <UserPlus className="w-4 h-4 mr-2" />
            Invite User
          </button>
          <button onClick={() => refetch()} className="btn-secondary" aria-label="Refresh" title="Refresh">
            <RefreshCw className="w-4 h-4" />
          </button>
        </div>
      </div>

      {/* Users Table */}
      <div className="flex-1 overflow-hidden">
        {isLoading ? (
          <div className="flex items-center justify-center h-64">
            <LoadingSpinner size="lg" />
          </div>
        ) : (
          <DataTable
            columns={COLUMNS}
            data={filteredUsers}
            sortConfig={sortConfig}
            onSort={() => {}}
            renderCell={(column, row) => {
              switch (column.key) {
                case 'role':
                  return (
                    <span className={`badge ${ROLE_COLORS[row.role as keyof typeof ROLE_COLORS] || 'bg-gray-500/20 text-gray-400'}`}>
                      {row.role}
                    </span>
                  );
                case 'status':
                  return (
                    <span className={`badge ${STATUS_COLORS[row.status as keyof typeof STATUS_COLORS] || 'bg-gray-500/20 text-gray-400'}`}>
                      {row.status}
                    </span>
                  );
                case 'last_active':
                  return row.last_active ? <span className="text-right text-dark-muted">{formatRelativeTime(row.last_active)}</span> : <span className="text-right text-dark-muted">Never</span>;
                case 'actions':
                  return (
                    <div className="flex items-center justify-end gap-1">
                      <button
                        onClick={() => navigate(`/users/${row.id}`)}
                        className="p-1.5 rounded hover:bg-blue-500/10 text-blue-400 hover:text-blue-300 transition-colors"
                        title="View Details"
                      >
                        <Eye className="w-4 h-4" />
                      </button>
                      <button
                        onClick={() => navigate(`/users/${row.id}/edit`)}
                        className="p-1.5 rounded hover:bg-gray-500/10 text-gray-400 hover:text-gray-300 transition-colors"
                        title="Edit"
                      >
                        <Edit className="w-4 h-4" />
                      </button>
                      <button
                        onClick={() => handleDelete(row.id)}
                        className="p-1.5 rounded hover:bg-red-500/10 text-red-400 hover:text-red-300 transition-colors"
                        title="Delete"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>
                  );
                default:
                  return <span>{row[column.key]}</span>;
              }
            }}
            emptyMessage="No users found"
            loading={isLoading}
          />
        )}
      </div>
    </div>
  );
}

export default Users;