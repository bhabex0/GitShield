import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Search, ChevronLeft, ChevronRight, Download, RefreshCw, Filter, Activity } from 'lucide-react';
import { formatDistanceToNow, format } from 'date-fns';
import { api } from '@/services/api';
import { useAlerts } from '@/context/AlertContext';
import type { WebhookEvent } from '@/types';

const actionBadgeClass: Record<string, string> = {
  push: 'badge-info',
  force_push: 'badge-crit',
  fork: 'badge-warning',
  pull_request: 'badge-success',
  create: 'badge-info',
  delete: 'badge-danger',
  release: 'badge-success',
  member: 'badge-warning',
  public: 'badge-danger',
} as const;

export function Events() {
  const navigate = useNavigate();
  const { showToast } = useAlerts();
  const [loading, setLoading] = useState(false);
  const [events, setEvents] = useState<WebhookEvent[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);
  const [filters, setFilters] = useState({
    search: '',
    action: '',
    actor: '',
    severity: '',
    from: '',
    to: '',
  });

  const fetchEvents = async () => {
    setLoading(true);
    try {
      const params = {
        page,
        page_size: pageSize,
        ...(filters.search && { search: filters.search }),
        ...(filters.action && { action: filters.action }),
        ...(filters.actor && { actor: filters.actor }),
        ...(filters.severity && { severity: filters.severity }),
        ...(filters.from && { from: filters.from }),
        ...(filters.to && { to: filters.to }),
      };
      const res = await api.getEvents(params);
      setEvents(res.data);
      setTotal(res.total);
    } catch (err) {
      showToast('error', 'Failed to load events');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchEvents();
  }, [page, pageSize, filters]);

  const handleFilterChange = (key: string, value: string) => {
    setFilters((prev) => ({ ...prev, [key]: value }));
    setPage(1);
  };

  const exportEvents = async () => {
    try {
      const res = await api.getEvents({ page_size: 10000, ...filters });
      const csv = [
        ['ID', 'Timestamp', 'Action', 'Actor', 'Repo', 'Ref', 'Commit', 'IP', 'Forced'],
        ...res.data.map((e) => [
          e.id,
          e.timestamp,
          e.action,
          e.actor.login,
          e.repo.full_name,
          e.ref || '',
          e.commit_sha || '',
          e.ip_address,
          e.forced ? 'true' : 'false',
        ]),
      ]
        .map((row) => row.map((v) => `"${String(v).replace(/"/g, '""')}"`).join(','))
        .join('\n');

      const blob = new Blob([csv], { type: 'text/csv' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `git-shield-events-${format(new Date(), 'yyyy-MM-dd')}.csv`;
      a.click();
      URL.revokeObjectURL(url);
      showToast('success', `Exported ${res.data.length} events`);
    } catch (err) {
      showToast('error', 'Export failed');
    }
  };

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-[24px] font-bold tracking-tight text-white">Events</h1>
          <p className="text-fg-tertiary text-sm mt-2">
            All GitHub webhook events with filtering and search
          </p>
        </div>
        <div className="flex items-center gap-3">
          <button className="btn-secondary btn-sm" onClick={exportEvents}>
            <Download className="w-4 h-4 mr-2" />
            Export CSV
          </button>
          <button className="btn-secondary btn-sm" onClick={fetchEvents} disabled={loading}>
            <RefreshCw className="w-4 h-4 mr-2" />
            Refresh
          </button>
        </div>
      </div>

      {/* Filters */}
      <div className="card p-4">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-3 mb-4">
          <div className="relative">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-fg-tertiary" />
            <input
              type="text"
              placeholder="Search events..."
              className="input pl-10"
              value={filters.search}
              onChange={(e) => handleFilterChange('search', e.target.value)} aria-label="Search events" />
          </div>
          <select
            className="input select"
            value={filters.action}
            onChange={(e) => handleFilterChange('action', e.target.value)} aria-label="Filter by action">
            <option value="">All Actions</option>
            <option value="push">Push</option>
            <option value="force_push">Force Push</option>
            <option value="fork">Fork</option>
            <option value="pull_request">Pull Request</option>
            <option value="create">Create</option>
            <option value="delete">Delete</option>
            <option value="release">Release</option>
            <option value="member">Member</option>
            <option value="public">Public</option>
          </select>
          <input
            type="text"
            placeholder="Actor (login or ID)"
            className="input"
            value={filters.actor}
            onChange={(e) => handleFilterChange('actor', e.target.value)} aria-label="Actor (login or ID)" />
          <input
            type="date"
            className="input"
            value={filters.from}
            onChange={(e) => handleFilterChange('from', e.target.value)} aria-label="Events from date" />
          <input
            type="date"
            className="input"
            value={filters.to}
            onChange={(e) => handleFilterChange('to', e.target.value)} aria-label="Events to date" />
          <button
            className="btn-secondary"
            onClick={() => {
              setFilters({ search: '', action: '', actor: '', severity: '', from: '', to: '' });
              setPage(1);
            }}
          >
            <Filter className="w-4 h-4 mr-2" />
            Clear Filters
          </button>
        </div>

        {/* Table - SPEC EXACT */}
        <div className="overflow-x-auto">
          <table className="table">
            <thead>
              <tr>
                <th style={{ width: '140px' }}>Time</th>
                <th style={{ width: '120px' }}>Action</th>
                <th style={{ width: '180px' }}>Actor</th>
                <th>Repository</th>
                <th style={{ width: '150px' }}>Ref / Commit</th>
                <th style={{ width: '140px' }}>IP</th>
                <th style={{ width: '80px' }}>Forced</th>
              </tr>
            </thead>
            <tbody>
              {events.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-16 text-center text-fg-tertiary">
                    <div className="empty-state py-8">
                      <Activity className="w-12 h-12 text-fg-muted opacity-40 mx-auto mb-3" />
                      <h3 className="text-sm text-slate-300 uppercase tracking-wider font-semibold">No events found</h3>
                      <p className="text-xs text-fg-muted mt-1">No events match the current filters</p>
                    </div>
                  </td>
                </tr>
              ) : (
                events.map((event) => (
                  <tr key={event.id} onClick={() => navigate(`/events/${event.id}`)} className="cursor-pointer hover:bg-white/2 transition-colors">
                    <td className="font-mono text-[11px] text-fg-muted">
                      {formatDistanceToNow(new Date(event.timestamp), { addSuffix: true })}
                    </td>
                    <td>
                      <span className={`badge ${actionBadgeClass[event.action] || 'badge-neutral'}`}>
                        {event.action.replace('_', ' ')}
                      </span>
                    </td>
                    <td>
                      <div className="flex items-center gap-2">
                        <div className="w-8 h-8 rounded-full bg-accent/10 flex items-center justify-center text-xs font-medium text-accent-text">
                          {event.actor.login.charAt(0)}
                        </div>
                        <span className="font-medium">@{event.actor.login}</span>
                      </div>
                    </td>
                    <td className="truncate max-w-[250px]">{event.repo.full_name}</td>
                    <td className="font-mono text-[11px] text-fg-muted">
                      {event.ref ? event.ref.replace('refs/heads/', '') : event.commit_sha?.slice(0, 8) || '—'}
                    </td>
                    <td className="font-mono text-[11px] text-fg-muted">{event.ip_address}</td>
                    <td>
                      {event.forced ? (
                        <span className="badge badge-crit">YES</span>
                      ) : (
                        <span className="badge badge-neutral">—</span>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        {total > pageSize && (
          <div className="flex items-center justify-between mt-6 pt-4 border-t border-border">
            <p className="text-sm text-fg-tertiary">
              Showing {(page - 1) * pageSize + 1} to {Math.min(page * pageSize, total)} of {total} events
            </p>
            <div className="flex items-center gap-2">
              <button
                className="btn-secondary btn-sm"
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                disabled={page === 1}
               aria-label="Previous" title="Previous">
                <ChevronLeft className="w-4 h-4" />
              </button>
              <span className="text-sm text-fg-tertiary px-3">
                Page {page} of {Math.ceil(total / pageSize)}
              </span>
              <button
                className="btn-secondary btn-sm"
                onClick={() => setPage((p) => Math.min(Math.ceil(total / pageSize), p + 1))}
                disabled={page >= Math.ceil(total / pageSize)}
               aria-label="Next" title="Next">
                <ChevronRight className="w-4 h-4" />
              </button>
              <select
                className="input select w-auto"
                value={pageSize}
                onChange={(e) => { setPageSize(Number(e.target.value)); setPage(1); }} aria-label="Events per page">
                <option value="25">25</option>
                <option value="50">50</option>
                <option value="100">100</option>
              </select>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

export default Events;