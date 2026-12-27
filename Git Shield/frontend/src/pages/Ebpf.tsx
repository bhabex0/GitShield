import { useState } from 'react';
import { Cpu } from 'lucide-react';
import { toast } from 'react-hot-toast';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { useAuthStore } from '../store/auth';

export function Ebpf() {
  const { hasRole } = useAuthStore();
  const canControl = hasRole('analyst');
  const { data: status, reload: reloadStatus } = useApiData(() => api.getEbpfStatus(), []);
  const { data: eventsData, reload: reloadEvents } = useApiData(() => api.getEbpfEvents(50), []);
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);

  const st = status || {};
  const events: any[] = eventsData?.events || [];
  const stats = st.stats || {};

  const refresh = () => {
    reloadStatus();
    reloadEvents();
  };

  const start = async (simulate: boolean) => {
    if (!canControl) {
      toast.error('Analyst role required to control eBPF sensors');
      return;
    }
    setBusy(true);
    setMessage('');
    try {
      const res = await api.startEbpf(simulate);
      setMessage(`Started in mode: ${res.mode || '-'}`);
      toast.success(`eBPF sensor: ${res.mode || 'started'}`);
      refresh();
    } catch (err: any) {
      setMessage(`Error: ${err?.message || 'eBPF start failed'}`);
    } finally {
      setBusy(false);
    }
  };

  const stop = async () => {
    if (!canControl) {
      toast.error('Analyst role required to control eBPF sensors');
      return;
    }
    setBusy(true);
    setMessage('');
    try {
      const res = await api.stopEbpf();
      setMessage(`Stopped; mode: ${res.mode || '-'}`);
      toast.success('eBPF sensor stopped');
      refresh();
    } catch (err: any) {
      setMessage(`Error: ${err?.message || 'eBPF stop failed'}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="page-title">eBPF Runtime Sensors</h1>
          <p className="page-subtitle">Honest availability status; real kernel loading is not implemented, simulation is opt-in and labelled.</p>
        </div>
        <button className="btn-secondary" onClick={refresh}>Refresh</button>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <div className="card p-3">
          <p className="section-label">Available</p>
          <p className={`text-base font-semibold ${st.available ? 'text-green-400' : 'text-yellow-400'}`}>{st.available ? 'yes' : 'no'}</p>
        </div>
        <div className="card p-3">
          <p className="section-label">Mode</p>
          <p className="text-base font-semibold text-dark-text">{st.mode || 'stopped'}</p>
        </div>
        <div className="card p-3">
          <p className="section-label">Running</p>
          <p className={`text-base font-semibold ${st.running ? 'text-green-400' : 'text-dark-muted'}`}>{st.running ? 'yes' : 'no'}</p>
        </div>
        <div className="card p-3">
          <p className="section-label">Events</p>
          <p className="text-lg font-semibold text-dark-text">{stats.total_events ?? events.length}</p>
        </div>
      </div>

      <div className="card p-4 space-y-2">
        <div className="flex flex-wrap items-center gap-2">
          <button className="btn-primary" onClick={() => start(false)} disabled={!canControl || busy}>Start real</button>
          <button className="btn-secondary" onClick={() => start(true)} disabled={!canControl || busy}>Start simulation</button>
          <button className="btn-danger" onClick={stop} disabled={!canControl || busy}>Stop</button>
          {!canControl && <span className="text-[10px] text-dark-muted">Analyst role required to control sensors.</span>}
          {message && <span className="text-[11px] text-dark-muted">{message}</span>}
        </div>
        {st.available === false && (
          <p className="text-[11px] text-yellow-400/90">
            Real instrumentation is unavailable. "Start simulation" produces clearly labelled synthetic events only.
          </p>
        )}
        <p className="text-[11px] text-dark-muted">{st.note || ''}</p>
      </div>

      <div className="card overflow-hidden">
        <div className="px-4 py-2 border-b border-dark-border flex items-center justify-between">
          <h2 className="font-semibold text-dark-text text-sm flex items-center gap-1.5"><Cpu className="w-3.5 h-3.5 text-primary-400" /> Recent events</h2>
          <span className="text-[10px] text-dark-muted">{events.length} shown</span>
        </div>
        <div className="table-container border-0 rounded-none">
          <table className="table">
            <thead><tr><th>Type</th><th>Process</th><th>Path / Target</th><th>Timestamp</th><th>Source</th></tr></thead>
            <tbody>
              {events.length === 0 ? (
                <tr><td colSpan={5} className="text-center text-dark-muted py-5">No runtime events yet. Start simulation above to generate labelled synthetic telemetry.</td></tr>
              ) : events.map((ev, i) => (
                <tr key={`${ev.timestamp || i}-${ev.type || ev.event_type || ''}`}>
                  <td>{ev.event_type || ev.type || '-'}</td>
                  <td>{ev.process || ev.pid || '-'}</td>
                  <td className="text-dark-muted">{ev.path || ev.target || '-'}</td>
                  <td className="text-dark-muted text-[11px]">{ev.timestamp || '-'}</td>
                  <td>
                    {ev.simulated ? <span className="badge badge-medium">simulated</span> : <span className="badge badge-info">live</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

export default Ebpf;
