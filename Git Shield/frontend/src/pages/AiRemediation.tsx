import { useState } from 'react';
import { Bot, RotateCcw, Play, Wrench } from 'lucide-react';
import { toast } from 'react-hot-toast';
import { api } from '../api/client';
import { useApiData } from '../hooks/useApi';
import { useAuthStore } from '../store/auth';

export function AiRemediation() {
  const { hasRole } = useAuthStore();
  const canAnalyst = hasRole('analyst');
  const canAdmin = hasRole('admin');
  const { data, reload } = useApiData(
    () =>
      Promise.all([
        api.getAiRemediationStatus().catch(() => ({})),
        api.getAiRemediationPlans().catch(() => ({ plans: [] })),
        api.getAiRemediationActions().catch(() => ({ actions: [] })),
      ]),
    []
  );
  const [findingId, setFindingId] = useState('');
  const [planMessage, setPlanMessage] = useState('');
  const [actionMessage, setActionMessage] = useState('');
  const [busy, setBusy] = useState(false);

  const status = data?.[0] || {};
  const plans: any[] = data?.[1]?.plans || [];
  const actions: any[] = data?.[2]?.actions || [];

  const createPlan = async () => {
    if (!canAnalyst) {
      toast.error('Analyst role required to generate remediation plans');
      return;
    }
    if (!findingId.trim()) {
      toast.error('Enter a finding ID');
      return;
    }
    setBusy(true);
    setPlanMessage('');
    try {
      const res = await api.createAiRemediationPlan({ finding_id: Number(findingId) });
      const p = res.plan || {};
      setPlanMessage(`Plan ${p.plan_id || ''}: ${p.title || ''} - ${res.note || ''}`);
      toast.success('Remediation plan generated');
      reload();
    } catch (err: any) {
      setPlanMessage(`Error: ${err?.message || 'Plan generation failed'}`);
    } finally {
      setBusy(false);
    }
  };

  const createAction = async (planId: string) => {
    if (!canAnalyst) {
      toast.error('Analyst role required to create remediation actions');
      return;
    }
    setBusy(true);
    setActionMessage('');
    try {
      const res = await api.createAiRemediationAction(planId);
      setActionMessage(`Action created: ${res.action?.action_id || ''}`);
      toast.success('Remediation action created');
      reload();
    } catch (err: any) {
      setActionMessage(`Error: ${err?.message || 'Action creation failed'}`);
    } finally {
      setBusy(false);
    }
  };

  const execute = async (actionId: string) => {
    if (!canAdmin) {
      toast.error('Admin role required to execute remediation actions');
      return;
    }
    setBusy(true);
    setActionMessage('');
    try {
      const res = await api.executeAiRemediationAction(actionId);
      setActionMessage(`Execute status: ${res.status || '-'} - ${res.message || ''}`);
      toast(res.message || `Execute status: ${res.status}`, { icon: res.status === 'completed' ? 'OK' : '!' });
      reload();
    } catch (err: any) {
      setActionMessage(`Error: ${err?.message || 'Execute failed'}`);
    } finally {
      setBusy(false);
    }
  };

  const rollback = async (actionId: string) => {
    if (!canAdmin) {
      toast.error('Admin role required to rollback remediation actions');
      return;
    }
    setBusy(true);
    setActionMessage('');
    try {
      const res = await api.rollbackAiRemediationAction(actionId);
      setActionMessage(`Rollback: ${res.status || '-'} - ${res.note || ''}`);
      toast(res.note || `Rollback: ${res.status}`, { icon: 'ℹ️' });
      reload();
    } catch (err: any) {
      setActionMessage(`Error: ${err?.message || 'Rollback failed'}`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="page-title">AI Remediation</h1>
          <p className="page-subtitle">Advisory remediation plans generated for human review. Automated file changes and PR creation are not implemented.</p>
        </div>
        <button className="btn-secondary" onClick={reload}>Refresh</button>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        <div className="card p-3">
          <p className="section-label">Mode</p>
          <p className="text-base font-semibold text-dark-text">{status.mode || 'advisory'}</p>
        </div>
        <div className="card p-3">
          <p className="section-label">Execution</p>
          <p className={`text-base font-semibold ${status.execution_available ? 'text-green-400' : 'text-yellow-400'}`}>
            {status.execution_available ? 'available' : 'not available'}
          </p>
        </div>
        <div className="card p-3">
          <p className="section-label">Plans</p>
          <p className="text-lg font-semibold text-dark-text">{plans.length}</p>
        </div>
        <div className="card p-3">
          <p className="section-label">Actions</p>
          <p className="text-lg font-semibold text-dark-text">{actions.length}</p>
        </div>
      </div>

      <div className="card p-3">
        <p className="text-[11px] text-yellow-400/90">{status.note || 'Plans are advisory only; no repository files are modified.'}</p>
      </div>

      <div className="card p-4 space-y-2">
        <h2 className="font-semibold text-dark-text text-sm flex items-center gap-1.5"><Bot className="w-3.5 h-3.5 text-primary-400" /> Generate plan from finding ID</h2>
        <div className="flex flex-wrap items-center gap-2">
          <input
            className="input w-40"
            type="number"
            min={1}
            placeholder="Finding ID"
            value={findingId}
            onChange={(e) => setFindingId(e.target.value)} aria-label="Finding ID" />
          <button className="btn-primary" onClick={createPlan} disabled={!canAnalyst || busy}>Generate plan</button>
          {!canAnalyst && <span className="text-[10px] text-dark-muted">Analyst role required to generate plans.</span>}
          {planMessage && <span className="text-[11px] text-dark-muted break-words">{planMessage}</span>}
        </div>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        <div className="card overflow-hidden">
          <div className="px-4 py-2 border-b border-dark-border flex items-center justify-between">
            <h2 className="font-semibold text-dark-text text-sm">Plans</h2>
            <span className="text-[10px] text-dark-muted">{plans.length} plan(s)</span>
          </div>
          <div className="table-container border-0 rounded-none">
            <table className="table">
              <thead><tr><th>Plan</th><th>Finding</th><th>Title</th><th>Type</th><th>Risk</th><th>Action</th></tr></thead>
              <tbody>
                {plans.length === 0 ? (
                  <tr><td colSpan={6} className="text-center text-dark-muted py-5">No remediation plans yet. Generate a plan from a finding ID above.</td></tr>
                ) : plans.map((p) => (
                  <tr key={p.plan_id}>
                    <td className="font-mono text-[10px]">{p.plan_id}</td>
                    <td>{p.finding_id ?? '-'}</td>
                    <td>{p.title || p.finding_type || '-'}</td>
                    <td>{p.remediation_type || '-'}</td>
                    <td>{p.risk_level || '-'}</td>
                    <td>
                      <button className="btn-secondary !px-2 !py-1" onClick={() => createAction(p.plan_id)} disabled={!canAnalyst || busy}>
                        Create action
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="card overflow-hidden">
          <div className="px-4 py-2 border-b border-dark-border flex items-center justify-between">
            <h2 className="font-semibold text-dark-text text-sm flex items-center gap-1.5"><Wrench className="w-3.5 h-3.5 text-primary-400" /> Actions</h2>
            <span className="text-[10px] text-dark-muted">{actions.length} action(s)</span>
          </div>
          <div className="table-container border-0 rounded-none">
            <table className="table">
              <thead><tr><th>Action</th><th>Plan</th><th>Status</th><th>Message</th><th>Controls</th></tr></thead>
              <tbody>
                {actions.length === 0 ? (
                  <tr><td colSpan={5} className="text-center text-dark-muted py-5">No remediation actions yet. Create an action from a plan.</td></tr>
                ) : actions.map((a) => (
                  <tr key={a.action_id || a.id}>
                    <td className="font-mono text-[10px]">{a.action_id || a.id || '-'}</td>
                    <td className="font-mono text-[10px]">{a.plan_id || '-'}</td>
                    <td><span className="badge badge-info">{a.status || 'pending'}</span></td>
                    <td className="text-dark-muted text-[11px]">{String(a.error_message || a.message || '-').slice(0, 70)}</td>
                    <td>
                      <div className="flex items-center gap-1">
                        <button
                          className="btn-secondary !px-2 !py-1"
                          onClick={() => execute(a.action_id || a.id)}
                          disabled={!canAdmin || busy}
                          title="Execute (admin)"
                        >
                          <Play className="w-3 h-3" />
                        </button>
                        <button
                          className="btn-secondary !px-2 !py-1"
                          onClick={() => rollback(a.action_id || a.id)}
                          disabled={!canAdmin || busy}
                          title="Rollback (admin)"
                        >
                          <RotateCcw className="w-3 h-3" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="px-4 py-2.5 border-t border-dark-border space-y-1">
            {actionMessage && <p className="text-[11px] text-dark-muted">{actionMessage}</p>}
            {!canAdmin && <p className="text-[10px] text-dark-muted">Admin role required to execute or rollback actions.</p>}
          </div>
        </div>
      </div>
    </div>
  );
}

export default AiRemediation;
