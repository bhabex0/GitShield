import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Search, ChevronLeft, ChevronRight, CheckCircle, Clock, AlertTriangle } from 'lucide-react';
import { formatDistanceToNow } from 'date-fns';
import { api } from '@/services/api';
import { useAlerts as useAlertContext } from '@/context/AlertContext';
import type { Alert } from '@/types';

const severityBadgeClass = {
  LOW: 'badge-low',
  MED: 'badge-med',
  HIGH: 'badge-high',
  CRIT: 'badge-crit',
} as const;

export function Alerts() {
  const navigate = useNavigate();
  const { showToast } = useAlertContext();
  const [loading, setLoading] = useState(false);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);
  const [filters, setFilters] = useState({
    search: '',
    severity: '',
    acknowledged: '',
    from: '',
    to: '',
  });

  const fetchAlerts = async () => {
    setLoading(true);
    try {
      const params = {
        page,
        page_size: pageSize,
        ...(filters.search && { search: filters.search }),
        ...(filters.severity && { severity: filters.severity }),
        ...(filters.acknowledged && { acknowledged: filters.acknowledged === 'true' }),
        ...(filters.from && { from: filters.from }),
        ...(filters.to && { to: filters.to }),
      };
      const res = await api.getAlerts(params);
      setAlerts(res.data);
      setTotal(res.total);
    } catch (err) {
      showToast('error', 'Failed to load alerts');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchAlerts();
  }, [page, pageSize, filters]);

  const handleFilterChange = (key: string, value: string) => {
    setFilters((prev) => ({ ...prev, [key]: value }));
    setPage(1);
  };

  const handleAcknowledge = async (alert: Alert, e: React.MouseEvent) => {
    e.stopPropagation();
    try {
      await api.acknowledgeAlert(alert.id, 'current_user');
      showToast('success', 'Alert acknowledged');
      fetchAlerts();
    } catch (err) {
      showToast('error', 'Failed to acknowledge alert');
    }
  };

  const handleRowClick = (alert: Alert) => {
    navigate(`/alerts/${alert.id}`);
  };

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-[24px] font-bold tracking-tight text-white">Alerts</h1>
          <p className="text-fg-tertiary text-sm mt-2">
            Security alerts with acknowledgment workflow
          </p>
        </div>
        <button className="btn-secondary btn-sm" onClick={fetchAlerts} disabled={loading}>
          <Clock className="w-4 h-4 mr-2" />
          Refresh
        </button>
      </div>

      {/* Filters */}
      <div className="card p-4">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3 mb-4">
          <div className="relative">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-fg-tertiary" />
            <input
              type="text"
              placeholder="Search alerts..."
              className="input pl-10"
              value={filters.search}
              onChange={(e) => handleFilterChange('search', e.target.value)} aria-label="Search alerts" />
          </div>
          <select
            className="input select"
            value={filters.severity}
            onChange={(e) => handleFilterChange('severity', e.target.value)} aria-label="Filter by severity">
            <option value="">All Severities</option>
            <option value="LOW">LOW</option>
            <option value="MED">MED</option>
            <option value="HIGH">HIGH</option>
            <option value="CRIT">CRIT</option>
          </select>
          <select
            className="input select"
            value={filters.acknowledged}
            onChange={(e) => handleFilterChange('acknowledged', e.target.value)} aria-label="Filter by acknowledgement state">
            <option value="">All</option>
            <option value="false">Unacknowledged</option>
            <option value="true">Acknowledged</option>
          </select>
          <input
            type="date"
            className="input"
            value={filters.from}
            onChange={(e) => handleFilterChange('from', e.target.value)} aria-label="Alerts from date" />
          <input
            type="date"
            className="input"
            value={filters.to}
            onChange={(e) => handleFilterChange('to', e.target.value)} aria-label="Alerts to date" />
        </div>

        {/* Table - SPEC EXACT */}
        <div className="overflow-x-auto">
          <table className="table">
            <thead>
              <tr>
                <th style={{ width: '100px' }}>Severity</th>
                <th style={{ width: '140px' }}>Time</th>
                <th>Rule</th>
                <th style={{ width: '180px' }}>Actor</th>
                <th>Repository</th>
                <th style={{ width: '120px' }}>Status</th>
                <th style={{ width: '80px' }}></th>
              </tr>
            </thead>
            <tbody>
              {alerts.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-16 text-center text-fg-tertiary">
                    <div className="empty-state py-8">
                      <AlertTriangle className="w-12 h-12 text-fg-muted opacity-40 mx-auto mb-3" />
                      <h3 className="text-sm text-slate-300 uppercase tracking-wider font-semibold">No alerts found</h3>
                      <p className="text-xs text-fg-muted mt-1">No alerts match the current filters</p>
                    </div>
                  </td>
                </tr>
              ) : (
                alerts.map((alert) => (
                  <tr key={alert.id} onClick={() => handleRowClick(alert)} className="cursor-pointer hover:bg-white/2 transition-colors">
                    <td>
                      <span className={`badge ${severityBadgeClass[alert.severity]}`}>
                        {alert.severity}
                      </span>
                    </td>
                    <td className="text-[11px] text-fg-muted font-mono">
                      {formatDistanceToNow(new Date(alert.created_at), { addSuffix: true })}
                    </td>
                    <td className="max-w-[300px] truncate">{alert.rule_detail}</td>
                    <td>
                      <div className="flex items-center gap-2">
                        <div className="w-8 h-8 rounded-full bg-accent/10 flex items-center justify-center text-xs font-medium text-accent-text">
                          {(alert.actor_login || alert.id).slice(0, 1).toUpperCase()}
                        </div>
                        <span className="font-medium">@{alert.actor_login || alert.event_id.slice(0, 8)}</span>
                      </div>
                    </td>
                    <td className="truncate max-w-[200px]">{alert.repo_full_name || alert.message.split('\n')[1]?.split(': ')[1] || '—'}</td>
                    <td>
                      {alert.acknowledged ? (
                        <span className="badge badge-success flex items-center gap-1">
                          <CheckCircle className="w-3 h-3" />
                          Acknowledged
                        </span>
                      ) : (
                        <span className="badge badge-warning">Pending</span>
                      )}
                    </td>
                    <td className="text-right">
                      {alert.acknowledged ? (
                        <span className="text-[11px] text-fg-muted font-mono">
                          {alert.acknowledged_by} · {formatDistanceToNow(new Date(alert.acknowledged_at!), { addSuffix: true })}
                        </span>
                      ) : (
                        <button
                          className="btn-secondary btn-sm"
                          onClick={(e) => { e.stopPropagation(); handleAcknowledge(alert, e); }}
                        >
                          Acknowledge
                        </button>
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
              Showing {(page - 1) * pageSize + 1} to {Math.min(page * pageSize, total)} of {total} alerts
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
                onChange={(e) => { setPageSize(Number(e.target.value)); setPage(1); }} aria-label="Alerts per page">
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

export default Alerts;