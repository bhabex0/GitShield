import { useEffect, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Search, ChevronLeft, ChevronRight, CheckCircle, Clock, Bell, Shield, AlertTriangle } from 'lucide-react';
import { formatDistanceToNow } from 'date-fns';
import { api } from '@/services/api';
import { useAlerts as useAlertContext } from '@/context/AlertContext';
import type { Alert } from '@/types';

const severityConfig = {
  LOW: { label: 'LOW', class: 'badge-low', icon: Bell },
  MED: { label: 'MED', class: 'badge-med', icon: Shield },
  HIGH: { label: 'HIGH', class: 'badge-high', icon: AlertTriangle },
  CRIT: { label: 'CRIT', class: 'badge-crit', icon: AlertTriangle },
};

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

  const handleAcknowledge = async (alert: Alert) => {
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
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold">Alerts</h1>
          <p className="text-fg-secondary text-sm mt-1">
            Security alerts with acknowledgment workflow
          </p>
        </div>
        <button className="btn-secondary btn-sm" onClick={fetchAlerts} disabled={loading}>
          <Clock className="w-4 h-4" />
          Refresh
        </button>
      </div>

      <div className="card p-4">
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3 mb-4">
          <div className="relative">
            <Search className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-fg-muted" />
            <input
              type="text"
              placeholder="Search alerts..."
              className="input pl-10"
              value={filters.search}
              onChange={(e) => handleFilterChange('search', e.target.value)}
            />
          </div>
          <select
            className="input select"
            value={filters.severity}
            onChange={(e) => handleFilterChange('severity', e.target.value)}
          >
            <option value="">All Severities</option>
            <option value="LOW">LOW</option>
            <option value="MED">MED</option>
            <option value="HIGH">HIGH</option>
            <option value="CRIT">CRIT</option>
          </select>
          <select
            className="input select"
            value={filters.acknowledged}
            onChange={(e) => handleFilterChange('acknowledged', e.target.value)}
          >
            <option value="">All</option>
            <option value="false">Unacknowledged</option>
            <option value="true">Acknowledged</option>
          </select>
          <input
            type="date"
            className="input"
            value={filters.from}
            onChange={(e) => handleFilterChange('from', e.target.value)}
          />
          <input
            type="date"
            className="input"
            value={filters.to}
            onChange={(e) => handleFilterChange('to', e.target.value)}
          />
        </div>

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
                  <td colSpan={7} className="py-12 text-center text-fg-muted">
                    No alerts found
                  </td>
                </tr>
              ) : (
                alerts.map((alert) => (
                  <tr key={alert.id} onClick={() => handleRowClick(alert)} className="cursor-pointer">
                    <td>
                      <span className={severityConfig[alert.severity].class}>
                        {severityConfig[alert.severity].label}
                      </span>
                    </td>
                    <td className="text-sm text-fg-secondary">
                      {formatDistanceToNow(new Date(alert.created_at), { addSuffix: true })}
                    </td>
                    <td className="max-w-[300px] truncate">{alert.rule_detail}</td>
                    <td>
                      <div className="flex items-center gap-2">
                        <div className="w-6 h-6 rounded-full bg-accent-dim flex items-center justify-center text-xs font-medium text-accent">
                          {alert.id.slice(0, 1).toUpperCase()}
                        </div>
                        <span className="font-medium">@{alert.id.slice(0, 8)}</span>
                      </div>
                    </td>
                    <td className="truncate max-w-[200px]">{alert.message.split('\n')[1]?.split(': ')[1] || '—'}</td>
                    <td>
                      {alert.acknowledged ? (
                        <span className="badge badge-success flex items-center gap-1">
                          <CheckCircle className="w-3 h-3" />
                          Acknowledged
                        </span>
                      ) : (
                        <span className="badge badge-med">Pending</span>
                      )}
                    </td>
                    <td className="text-right">
                      {alert.acknowledged ? (
                        <span className="text-xs text-fg-secondary">
                          {alert.acknowledged_by} · {formatDistanceToNow(new Date(alert.acknowledged_at!), { addSuffix: true })}
                        </span>
                      ) : (
                        <button
                          className="btn-secondary btn-sm"
                          onClick={(e) => { e.stopPropagation(); handleAcknowledge(alert); }}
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

        {total > pageSize && (
          <div className="flex items-center justify-between mt-4 pt-4 border-t border-border">
            <p className="text-sm text-fg-secondary">
              Showing {(page - 1) * pageSize + 1} to {Math.min(page * pageSize, total)} of {total} alerts
            </p>
            <div className="flex items-center gap-2">
              <button
                className="btn-secondary btn-sm"
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                disabled={page === 1}
              >
                <ChevronLeft className="w-4 h-4" />
              </button>
              <span className="text-sm text-fg-secondary px-3">
                Page {page} of {Math.ceil(total / pageSize)}
              </span>
              <button
                className="btn-secondary btn-sm"
                onClick={() => setPage((p) => Math.min(Math.ceil(total / pageSize), p + 1))}
                disabled={page >= Math.ceil(total / pageSize)}
              >
                <ChevronRight className="w-4 h-4" />
              </button>
              <select
                className="input select w-auto"
                value={pageSize}
                onChange={(e) => { setPageSize(Number(e.target.value)); setPage(1); }}
              >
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