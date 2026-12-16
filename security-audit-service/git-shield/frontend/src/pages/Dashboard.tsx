import { useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Users,
  Globe,
  TrendingUp,
  Clock,
  RefreshCw,
  ExternalLink,
} from 'lucide-react';
import { formatDistanceToNow } from 'date-fns';
import { api } from '@/services/api';
import { useWebSocket } from '@/context/WebSocketContext';
import { useAlerts } from '@/context/AlertContext';
import type { DashboardStats, WebhookEvent, Alert } from '@/types';

const actionIcons: Record<string, React.ReactNode> = {
  push: <Activity className="w-4 h-4" />,
  fork: <Globe className="w-4 h-4" />,
  pull_request: <TrendingUp className="w-4 h-4" />,
  create: <Activity className="w-4 h-4" />,
  delete: <AlertTriangle className="w-4 h-4" />,
  release: <TrendingUp className="w-4 h-4" />,
  member: <Users className="w-4 h-4" />,
  public: <Globe className="w-4 h-4" />,
};

export function Dashboard() {
  const { stats, connected } = useWebSocket();
  const { showToast } = useAlerts();
  const [loading, setLoading] = useState(true);
  const [dashboardStats, setDashboardStats] = useState<DashboardStats | null>(null);
  const [recentEvents, setRecentEvents] = useState<WebhookEvent[]>([]);
  const [recentAlerts, setRecentAlerts] = useState<Alert[]>([]);

  const fetchData = async () => {
    try {
      const [statsRes, eventsRes, alertsRes] = await Promise.all([
        api.getStats(24),
        api.getEvents({ page_size: 10 }),
        api.getAlerts({ page_size: 10, acknowledged: false }),
      ]);
      setDashboardStats(statsRes);
      setRecentEvents(eventsRes.data);
      setRecentAlerts(alertsRes.data);
    } catch (err) {
      showToast('error', 'Failed to load dashboard data');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
    const interval = setInterval(fetchData, 30000);
    return () => clearInterval(interval);
  }, []);

  useEffect(() => {
    if (stats) setDashboardStats(stats);
  }, [stats]);

  const statCards = [
    {
      label: 'Events (24h)',
      value: dashboardStats?.total_events ?? 0,
      icon: Activity,
      color: 'text-info',
      trend: '+12%',
    },
    {
      label: 'Alerts (24h)',
      value: dashboardStats?.alerts_24h ?? 0,
      icon: AlertTriangle,
      color: 'text-warning',
      trend: '+5%',
    },
    {
      label: 'Unique Actors',
      value: dashboardStats?.top_actors?.length ?? 0,
      icon: Users,
      color: 'text-success',
      trend: '+2%',
    },
    {
      label: 'Unique IPs',
      value: dashboardStats?.top_ips?.length ?? 0,
      icon: Globe,
      color: 'text-info',
      trend: '-1%',
    },
  ];

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="loading-spinner w-8 h-8 border-3" />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-semibold">Dashboard</h1>
          <p className="text-fg-secondary text-sm mt-1">
            Security overview for the last 24 hours
          </p>
        </div>
        <div className="flex items-center gap-3">
          <span className={`flex items-center gap-1.5 px-3 py-1 rounded-lg text-xs font-medium ${connected ? 'text-success bg-success-dim' : 'text-danger bg-danger-dim'}`}>
            <span className="w-1.5 h-1.5 rounded-full bg-current" />
            {connected ? 'Live' : 'Offline'}
          </span>
          <button className="btn-secondary btn-sm" onClick={fetchData} disabled={loading}>
            <RefreshCw className="w-4 h-4" />
            Refresh
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {statCards.map((stat) => (
          <div key={stat.label} className="card p-5">
            <div className="flex items-start justify-between">
              <div>
                <p className="text-fg-secondary text-sm font-medium">{stat.label}</p>
                <p className="text-2xl font-bold mt-1">{stat.value}</p>
                <p className="text-success text-xs mt-1">{stat.trend} vs last 24h</p>
              </div>
              <div className={`p-2 rounded-lg bg-opacity-10 ${stat.color}`}>
                <stat.icon className="w-5 h-5" />
              </div>
            </div>
          </div>
        ))}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="card">
          <div className="p-4 border-b border-border flex items-center justify-between">
            <h2 className="font-semibold">Recent Events</h2>
            <a href="/events" className="text-xs text-accent hover:underline flex items-center gap-1">
              View all <ExternalLink className="w-3 h-3" />
            </a>
          </div>
          <div className="overflow-x-auto">
            <table className="table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Action</th>
                  <th>Actor</th>
                  <th>Repo</th>
                  <th>IP</th>
                </tr>
              </thead>
              <tbody>
                {recentEvents.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-12 text-center text-fg-muted">
                      No recent events
                    </td>
                  </tr>
                ) : (
                  recentEvents.map((event) => (
                    <tr key={event.id}>
                      <td className="font-mono text-xs text-fg-secondary">
                        {formatDistanceToNow(new Date(event.timestamp), { addSuffix: true })}
                      </td>
                      <td>
                        <span className="inline-flex items-center gap-1.5">
                          {actionIcons[event.action] || <Activity className="w-4 h-4" />}
                          <span className="text-sm capitalize">{event.action.replace('_', ' ')}</span>
                          {event.forced && (
                            <span className="badge badge-crit">FORCED</span>
                          )}
                        </span>
                      </td>
                      <td>
                        <div className="flex items-center gap-2">
                          <div className="w-6 h-6 rounded-full bg-accent-dim flex items-center justify-center text-xs font-medium text-accent">
                            {event.actor.login.charAt(0)}
                          </div>
                          <span className="text-sm font-medium">@{event.actor.login}</span>
                        </div>
                      </td>
                      <td className="text-sm truncate max-w-[200px]">{event.repo.full_name}</td>
                      <td className="font-mono text-xs text-fg-secondary">{event.ip_address}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        <div className="card">
          <div className="p-4 border-b border-border flex items-center justify-between">
            <h2 className="font-semibold">Active Alerts</h2>
            <a href="/alerts" className="text-xs text-accent hover:underline flex items-center gap-1">
              View all <ExternalLink className="w-3 h-3" />
            </a>
          </div>
          <div className="divide-y divide-border">
            {recentAlerts.length === 0 ? (
              <div className="empty-state py-12">
                <AlertTriangle className="w-12 h-12" />
                <p className="mt-2">No active alerts</p>
              </div>
            ) : (
              recentAlerts.map((alert) => (
                <div key={alert.id} className="p-4 hover:bg-bg-tertiary cursor-pointer" onClick={() => window.location.href = `/alerts/${alert.id}`}>
                  <div className="flex items-start justify-between gap-4">
                    <div className="flex-1 min-w-0">
                      <div className="flex items-center gap-2 mb-1">
                        <span className={`badge ${alert.severity.toLowerCase()}`}>{alert.severity}</span>
                        <span className="text-xs text-fg-secondary">
                          {formatDistanceToNow(new Date(alert.created_at), { addSuffix: true })}
                        </span>
                      </div>
                      <p className="font-medium text-sm">{alert.rule_detail}</p>
                      <p className="text-xs text-fg-secondary mt-1 font-mono">{alert.message.split('\n')[0]}</p>
                    </div>
                    <Clock className="w-5 h-5 text-fg-muted flex-shrink-0 mt-1" />
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {dashboardStats && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="card p-5">
            <h3 className="font-semibold mb-4">Top Actors</h3>
            <div className="space-y-3">
              {dashboardStats.top_actors.slice(0, 5).map((actor, i) => (
                <div key={actor.login} className="flex items-center justify-between">
                  <div className="flex items-center gap-3">
                    <span className="w-6 h-6 rounded-full bg-accent-dim flex items-center justify-center text-xs font-medium text-accent">
                      {i + 1}
                    </span>
                    <div>
                      <p className="font-medium text-sm">@{actor.login}</p>
                      <p className="text-xs text-fg-secondary">{actor.count} events</p>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="card p-5">
            <h3 className="font-semibold mb-4">Events by Action</h3>
            <div className="space-y-3">
              {dashboardStats.events_by_action.slice(0, 5).map((item) => (
                <div key={item.action} className="flex items-center justify-between">
                  <span className="capitalize text-sm">{item.action.replace('_', ' ')}</span>
                  <div className="flex items-center gap-2">
                    <div className="flex-1 h-2 bg-bg-tertiary rounded-full overflow-hidden">
                      <div
                        className="h-full bg-accent rounded-full transition-all"
                        style={{ width: `${Math.max(10, (item.count / (dashboardStats.events_by_action[0]?.count || 1)) * 100)}%` }}
                      />
                    </div>
                    <span className="text-xs text-fg-secondary font-mono w-12 text-right">{item.count}</span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}