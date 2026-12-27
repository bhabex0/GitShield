import { useEffect, useState, useMemo } from 'react';
import {
  Activity,
  AlertTriangle,
  Users,
  Globe,
  TrendingUp,
  RefreshCw,
  BarChart2,
  PieChart,
  ArrowUpRight,
  ArrowDownRight,
} from 'lucide-react';
import { formatDistanceToNow, format, subHours, eachHourOfInterval } from 'date-fns';
import { api } from '@/services/api';
import { useWebSocket } from '@/context/WebSocketContext';
import { useAlerts } from '@/context/AlertContext';
import type { DashboardStats, WebhookEvent, Alert } from '@/types';

const actionIcons: Record<string, React.ReactNode> = {
  push: <Activity className="w-4 h-4" />,
  force_push: <AlertTriangle className="w-4 h-4" />,
  fork: <Globe className="w-4 h-4" />,
  pull_request: <TrendingUp className="w-4 h-4" />,
  create: <Activity className="w-4 h-4" />,
  delete: <AlertTriangle className="w-4 h-4" />,
  release: <TrendingUp className="w-4 h-4" />,
  member: <Users className="w-4 h-4" />,
  public: <Globe className="w-4 h-4" />,
};

const severityBadgeClass = {
  LOW: 'badge-low',
  MED: 'badge-med',
  HIGH: 'badge-high',
  CRIT: 'badge-crit',
} as const;

function EventRow({ event }: { event: WebhookEvent }) {
  return (
    <tr className="cursor-pointer hover:bg-white/2 transition-colors">
      <td className="font-mono text-[11px] text-fg-muted">
        {formatDistanceToNow(new Date(event.timestamp), { addSuffix: true })}
      </td>
      <td>
        <span className="flex items-center gap-1.5">
          {actionIcons[event.action] || <Activity className="w-4 h-4" />}
          <span className="text-sm capitalize">{event.action.replace('_', ' ')}</span>
          {event.forced && <span className="badge badge-crit">FORCED</span>}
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
          <span className="badge badge-crit">FORCED</span>
        ) : (
          <span className="badge badge-neutral">—</span>
        )}
      </td>
    </tr>
  );
}

export function Dashboard() {
  const { stats, connected } = useWebSocket();
  const { showToast } = useAlerts();
  const [loading, setLoading] = useState(true);
  const [dashboardStats, setDashboardStats] = useState<DashboardStats | null>(null);
  const [recentEvents, setRecentEvents] = useState<WebhookEvent[]>([]);
  const [recentAlerts, setRecentAlerts] = useState<Alert[]>([]);
  const [timeRange, setTimeRange] = useState<'24h' | '7d' | '30d'>('24h');

  const fetchData = async () => {
    try {
      const hours = timeRange === '24h' ? 24 : timeRange === '7d' ? 168 : 720;
      const [statsRes, eventsRes, alertsRes] = await Promise.all([
        api.getStats(hours),
        api.getEvents({ page_size: 15 }),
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
  }, [timeRange]);

  useEffect(() => {
    if (stats) setDashboardStats(stats);
  }, [stats]);

  const eventsByHour = useMemo(() => {
    const hours = timeRange === '24h' ? 24 : timeRange === '7d' ? 168 : 720;
    const interval = eachHourOfInterval({
      start: subHours(new Date(), hours),
      end: new Date(),
    });
    const counts = new Map<string, number>();
    recentEvents.forEach(e => {
      const hour = format(new Date(e.timestamp), 'yyyy-MM-dd HH:00');
      counts.set(hour, (counts.get(hour) || 0) + 1);
    });
    return interval.map(h => ({
      hour: format(h, 'HH:00'),
      count: counts.get(format(h, 'yyyy-MM-dd HH:00')) || 0,
    }));
  }, [recentEvents, timeRange]);

  const alertsBySeverity = useMemo(() => {
    const counts = { LOW: 0, MED: 0, HIGH: 0, CRIT: 0 };
    recentAlerts.forEach(a => { counts[a.severity as keyof typeof counts]++; });
    return Object.entries(counts).map(([severity, count]) => ({ severity, count }));
  }, [recentAlerts]);

  const topActions = useMemo(() => {
    const counts = new Map<string, number>();
    recentEvents.forEach(e => {
      counts.set(e.action, (counts.get(e.action) || 0) + 1);
    });
    return Array.from(counts.entries())
      .map(([action, count]) => ({ action, count }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 6);
  }, [recentEvents]);

  const statCards = [
    {
      label: 'Events (24h)',
      value: dashboardStats?.total_events ?? 0,
      icon: Activity,
      color: 'text-info',
      trend: '+12%',
      trendUp: true,
    },
    {
      label: 'Alerts (24h)',
      value: dashboardStats?.alerts_24h ?? 0,
      icon: AlertTriangle,
      color: 'text-warning',
      trend: '+5%',
      trendUp: true,
    },
    {
      label: 'Unique Actors',
      value: dashboardStats?.top_actors?.length ?? 0,
      icon: Users,
      color: 'text-success',
      trend: '+2%',
      trendUp: true,
    },
    {
      label: 'Unique IPs',
      value: dashboardStats?.top_ips?.length ?? 0,
      icon: Globe,
      color: 'text-info',
      trend: '-1%',
      trendUp: false,
    },
  ];

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="loading-spinner-lg" />
      </div>
    );
  }

  const maxEventCount = Math.max(1, ...eventsByHour.map(e => e.count));
  const maxAlertCount = Math.max(1, ...alertsBySeverity.map(e => e.count));
  const maxTopActionCount = topActions[0]?.count || 1;

  return (
    <div className="space-y-6 animate-fadeInUp">
      {/* Page Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-[24px] font-bold tracking-tight text-white">Dashboard</h1>
          <p className="text-fg-tertiary text-sm mt-2">
            Security overview for the last {timeRange === '24h' ? '24 hours' : timeRange === '7d' ? '7 days' : '30 days'}
          </p>
        </div>
        <div className="flex flex-col sm:flex-row items-center gap-4">
          <div className="flex items-center gap-1 border border-border rounded-lg p-1 bg-bg-tertiary/50">
            {(['24h', '7d', '30d'] as const).map((range) => (
              <button
                key={range}
                onClick={() => setTimeRange(range)}
                className={`px-3 py-1.5 rounded-md text-sm font-medium transition-all ${
                  timeRange === range
                    ? 'bg-accent/10 text-accent-text shadow-glow'
                    : 'text-fg-tertiary hover:bg-bg-tertiary'
                }`}
              >
                {range}
              </button>
            ))}
          </div>
          <div className="flex items-center gap-3">
            <span className={`flex items-center gap-1.5 px-3 py-1 rounded-lg text-xs font-medium ${connected ? 'text-success bg-success/10' : 'text-danger-text bg-danger/10'}`}>
              <span className="w-1.5 h-1.5 rounded-full bg-current animate-pulse" />
              {connected ? 'Live' : 'Offline'}
            </span>
            <button className="btn-secondary btn-sm" onClick={fetchData} disabled={loading}>
              <RefreshCw className="w-4 h-4 mr-2" />
              Refresh
            </button>
          </div>
        </div>
      </div>

      {/* KPI Cards - SPEC: 32px mono weight 700 */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-5">
        {statCards.map((stat, i) => (
          <div key={stat.label} className="card p-4 animate-fadeInUp" style={{ animationDelay: `${i * 100}ms` }}>
            <div className="flex items-start justify-between">
              <div>
                <p className="text-fg-tertiary text-sm font-medium uppercase tracking-wider">{stat.label}</p>
                <p className="font-mono font-bold text-[32px] text-white mt-2">{stat.value.toLocaleString()}</p>
                <p className={`${stat.trendUp ? 'text-success' : 'text-danger'} text-[11px] mt-2 flex items-center gap-1`}>
                  {stat.trendUp ? <ArrowUpRight className="w-3 h-3" /> : <ArrowDownRight className="w-3 h-3" />}
                  <span>{stat.trend}</span>
                  <span className="text-fg-tertiary">vs last period</span>
                </p>
              </div>
              <div className="p-3 rounded-lg bg-accent/10">
                <stat.icon className="w-6 h-6 text-accent" />
              </div>
            </div>
          </div>
        ))}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 space-y-6">
          {/* Events by Hour - Chart */}
          <div className="card p-4">
            <div className="flex items-center justify-between mb-4">
              <h2 className="font-semibold text-[14px] text-slate-300 uppercase tracking-wider flex items-center gap-2">
                <BarChart2 className="w-5 h-5" />
                Events by Hour
              </h2>
              <span className="text-[11px] text-fg-muted font-mono">Last {timeRange === '24h' ? '24h' : timeRange === '7d' ? '7d' : '30d'}</span>
            </div>
            <div className="h-64 flex items-stretch gap-1.5 px-2">
              {eventsByHour.map((item, idx) => (
                <div key={item.hour + '-' + idx} className="flex-1 h-full min-w-0 flex flex-col items-center gap-2">
                  <div className="w-full flex-1 flex items-end">
                    <div
                      className="chart-bar-primary w-full rounded-t transition-all hover:from-accent/80 cursor-pointer"
                      style={{ height: `${Math.max(4, (item.count / maxEventCount) * 100)}%` }}
                      title={`${item.count} events at ${item.hour}`}
                    />
                  </div>
                  <span className="text-[11px] text-fg-muted font-mono">{item.hour}</span>
                </div>
              ))}
            </div>
          </div>

          {/* Recent Events Table - SPEC EXACT */}
          <div className="card p-0 overflow-hidden">
            <div className="p-4 border-b border-border flex items-center justify-between">
              <h2 className="font-semibold text-[14px] text-slate-300 uppercase tracking-wider flex items-center gap-2">
                <AlertTriangle className="w-5 h-5" />
                Recent Events
              </h2>
            </div>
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
                  {recentEvents.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="py-16 text-center text-fg-tertiary">
                        <div className="empty-state py-8">
                          <Activity className="w-12 h-12 text-fg-muted opacity-40 mx-auto mb-3" />
                          <h3 className="text-sm text-slate-300 uppercase tracking-wider font-semibold">No recent events</h3>
                          <p className="text-xs text-fg-muted mt-1">No events in the selected time range</p>
                        </div>
                      </td>
                    </tr>
                  ) : (
                    recentEvents.map((event) => (
                      <EventRow key={event.id} event={event} />
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        <div className="space-y-6">
          {/* Alerts by Severity - Chart */}
          <div className="card p-4">
            <div className="flex items-center justify-between mb-4">
              <h2 className="font-semibold text-[14px] text-slate-300 uppercase tracking-wider flex items-center gap-2">
                <PieChart className="w-5 h-5" />
                Alerts by Severity
              </h2>
              <span className="text-[11px] text-fg-muted font-mono">Unacknowledged only</span>
            </div>
            <div className="h-48 flex items-stretch justify-center gap-3 px-2">
              {alertsBySeverity.map((item) => (
                <div key={item.severity} className="flex-1 h-full min-w-0 flex flex-col items-center gap-2">
                  <div className="w-full flex-1 flex items-end">
                    <div
                      className={`chart-bar-${item.severity.toLowerCase()} w-full rounded-t transition-all duration-300`}
                      style={{ height: `${Math.max(8, (item.count / maxAlertCount) * 100)}%` }}
                    />
                  </div>
                  <div className="flex flex-col items-center gap-1">
                    <span className={`badge ${severityBadgeClass[item.severity as keyof typeof severityBadgeClass]}`}>{item.severity}</span>
                    <span className="text-[11px] font-mono text-fg-muted">{item.count}</span>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Top Actions - Horizontal bars */}
          <div className="card p-4">
            <h2 className="font-semibold text-[14px] text-slate-300 uppercase tracking-wider mb-4 flex items-center gap-2">
              <BarChart2 className="w-5 h-5" />
              Top Actions
            </h2>
            <div className="space-y-3">
              {topActions.map((item, idx) => (
                <div key={item.action} className="flex items-center justify-between">
                  <div className="flex items-center gap-3">
                    <span className="w-6 h-6 rounded-full bg-accent/10 flex items-center justify-center text-xs font-medium text-accent-text">
                      {idx + 1}
                    </span>
                    <span className="capitalize text-sm">{item.action.replace('_', ' ')}</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <div className="flex-1 h-2 bg-bg-tertiary rounded-full overflow-hidden" style={{ width: '120px' }}>
                      <div
                        className="h-full bg-accent rounded-full transition-all duration-500"
                        style={{ width: `${(item.count / maxTopActionCount) * 100}%` }}
                      />
                    </div>
                    <span className="text-[11px] text-fg-muted font-mono w-12 text-right">{item.count}</span>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Top Actors */}
          <div className="card p-4">
            <h2 className="font-semibold text-[14px] text-slate-300 uppercase tracking-wider mb-4 flex items-center gap-2">
              <Users className="w-5 h-5" />
              Top Actors
            </h2>
            <div className="space-y-3">
              {dashboardStats?.top_actors?.slice(0, 5).map((actor, i) => (
                <div key={actor.login} className="flex items-center justify-between">
                  <div className="flex items-center gap-3">
                    <span className="w-6 h-6 rounded-full bg-accent/10 flex items-center justify-center text-xs font-medium text-accent-text">
                      {i + 1}
                    </span>
                    <div>
                      <p className="font-medium text-sm">@{actor.login}</p>
                      <p className="text-[11px] text-fg-muted">{actor.count} events</p>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

export default Dashboard;