import { useEffect, useState } from 'react';
import { Plus, Edit, Trash2, Save, X, Shield, AlertTriangle, Globe, Users, Hash, Activity } from 'lucide-react';
import { api } from '@/services/api';
import { useAlerts } from '@/context/AlertContext';
import type { AnomalyRule } from '@/types';

const conditionIcons: Record<string, React.ReactNode> = {
  clone_rate: <Activity className="w-4 h-4" />,
  force_push_protected: <Shield className="w-4 h-4" />,
  fork_then_mass_push: <Globe className="w-4 h-4" />,
  new_account: <Users className="w-4 h-4" />,
  auth_failures: <AlertTriangle className="w-4 h-4" />,
  webhook_tampering: <Hash className="w-4 h-4" />,
  public_repo: <Globe className="w-4 h-4" />,
  branch_protection_bypass: <Shield className="w-4 h-4" />,
  tag_release: <Hash className="w-4 h-4" />,
  delete_branch: <AlertTriangle className="w-4 h-4" />,
  member_added: <Users className="w-4 h-4" />,
  secret_exposure: <AlertTriangle className="w-4 h-4" />,
} as const;

const severityOrder = { LOW: 0, MED: 1, HIGH: 2, CRIT: 3 };

const severityBadgeClass = {
  LOW: 'badge-low',
  MED: 'badge-med',
  HIGH: 'badge-high',
  CRIT: 'badge-crit',
} as const;

export function Rules() {
  const { showToast } = useAlerts();
  const [rules, setRules] = useState<AnomalyRule[]>([]);
  const [loading, setLoading] = useState(true);
  const [showModal, setShowModal] = useState(false);
  const [editingRule, setEditingRule] = useState<AnomalyRule | null>(null);
  const [formData, setFormData] = useState<Omit<AnomalyRule, 'name'> & { name: string }>({
    name: '',
    description: '',
    condition: 'clone_rate',
    threshold: 5,
    window_seconds: 600,
    severity: 'MED',
  });

  const fetchRules = async () => {
    try {
      const data = await api.getRules();
      setRules(data.sort((a, b) => severityOrder[b.severity] - severityOrder[a.severity]));
    } catch (err) {
      showToast('error', 'Failed to load rules');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchRules();
  }, []);

  const openCreateModal = () => {
    setEditingRule(null);
    setFormData({
      name: '',
      description: '',
      condition: 'clone_rate',
      threshold: 5,
      window_seconds: 600,
      severity: 'MED',
    });
    setShowModal(true);
  };

  const openEditModal = (rule: AnomalyRule) => {
    setEditingRule(rule);
    setFormData({ ...rule });
    setShowModal(true);
  };

  const closeModal = () => {
    setShowModal(false);
    setEditingRule(null);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      if (editingRule) {
        await api.updateRule(editingRule.name, formData);
        showToast('success', 'Rule updated');
      } else {
        await api.createRule(formData);
        showToast('success', 'Rule created');
      }
      closeModal();
      fetchRules();
    } catch (err) {
      showToast('error', editingRule ? 'Failed to update rule' : 'Failed to create rule');
    }
  };

  const handleDelete = async (name: string) => {
    if (!confirm(`Delete rule "${name}"?`)) return;
    try {
      await api.deleteRule(name);
      showToast('success', 'Rule deleted');
      fetchRules();
    } catch (err) {
      showToast('error', 'Failed to delete rule');
    }
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-64">
        <div className="loading-spinner-lg" />
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-[24px] font-bold tracking-tight text-white">Anomaly Rules</h1>
          <p className="text-fg-tertiary text-sm mt-2">
            Configure detection thresholds and severities
          </p>
        </div>
        <button className="btn-primary" onClick={openCreateModal}>
          <Plus className="w-4 h-4 mr-2" />
          Add Rule
        </button>
      </div>

      {/* Rules Table */}
      <div className="card p-0 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="table">
            <thead>
              <tr>
                <th style={{ width: '40px' }}>#</th>
                <th>Name</th>
                <th>Condition</th>
                <th style={{ width: '120px' }}>Threshold</th>
                <th style={{ width: '100px' }}>Window</th>
                <th style={{ width: '100px' }}>Severity</th>
                <th style={{ width: '120px' }}></th>
              </tr>
            </thead>
            <tbody>
              {rules.length === 0 ? (
                <tr>
                  <td colSpan={7} className="py-16 text-center text-fg-tertiary">
                    <div className="empty-state py-8">
                      <Shield className="w-12 h-12 text-fg-muted opacity-40 mx-auto mb-3" />
                      <h3 className="text-sm text-slate-300 uppercase tracking-wider font-semibold">No rules configured</h3>
                      <p className="text-xs text-fg-muted mt-1">Click "Add Rule" to create your first rule</p>
                      <button className="btn-primary mt-3" onClick={openCreateModal}>
                        <Plus className="w-4 h-4 mr-2" />
                        Add Rule
                      </button>
                    </div>
                  </td>
                </tr>
              ) : (
                rules.map((rule, i) => (
                  <tr key={rule.name}>
                    <td className="text-fg-tertiary text-sm font-mono">{i + 1}</td>
                    <td className="font-medium">{rule.name}</td>
                    <td>
                      <span className="flex items-center gap-2">
                        {conditionIcons[rule.condition] || <Activity className="w-4 h-4" />}
                        <span className="capitalize text-sm">{rule.condition.replace(/_/g, ' ')}</span>
                      </span>
                    </td>
                    <td className="font-mono text-sm">{rule.threshold}</td>
                    <td className="text-sm">
                      {rule.window_seconds > 0
                        ? `${rule.window_seconds / 60}m`
                        : 'N/A'}
                    </td>
                    <td>
                      <span className={`badge ${severityBadgeClass[rule.severity]}`}>
                        {rule.severity}
                      </span>
                    </td>
                    <td>
                      <div className="flex items-center gap-2">
                        <button
                          className="btn-ghost btn-sm"
                          onClick={() => openEditModal(rule)}
                          aria-label="Edit rule"
                        >
                          <Edit className="w-4 h-4" />
                        </button>
                        <button
                          className="btn-ghost btn-sm text-danger hover:bg-danger/10 hover:text-danger-text"
                          onClick={() => handleDelete(rule.name)}
                          aria-label="Delete rule"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Modal */}
      {showModal && (
        <div className="modal-overlay" onClick={closeModal}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h2 className="modal-title">
                {editingRule ? 'Edit Rule' : 'Create Rule'}
              </h2>
              <button className="modal-close" onClick={closeModal} aria-label="Close" title="Close"><X className="w-5 h-5" />
              </button>
            </div>
            <form onSubmit={handleSubmit} className="modal-body space-y-4" id="rule-form">
              <div>
                <label className="block text-sm font-medium text-fg-secondary mb-1" htmlFor="lbl-rule-name">
                  Rule Name <span className="text-danger">*</span>
                </label>
                <input
                  type="text"
                  className="input"
                  value={formData.name}
                  onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                  placeholder="e.g., high_clone_rate"
                  required
                  disabled={!!editingRule} id="lbl-rule-name" />
                <p className="text-xs text-fg-tertiary mt-1">
                  Unique identifier, cannot be changed after creation
                </p>
              </div>

              <div>
                <label className="block text-sm font-medium text-fg-tertiary mb-1" htmlFor="lbl-description">
                  Description
                </label>
                <textarea
                  className="input"
                  value={formData.description}
                  onChange={(e) => setFormData({ ...formData, description: e.target.value })}
                  placeholder="What does this rule detect?"
                  rows={2} id="lbl-description" />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-sm font-medium text-fg-tertiary mb-1" htmlFor="lbl-condition">
                    Condition <span className="text-danger">*</span>
                  </label>
                  <select
                    className="input select"
                    value={formData.condition}
                    onChange={(e) => setFormData({ ...formData, condition: e.target.value })}
                    required id="lbl-condition">
                    <option value="clone_rate">Excessive Clones</option>
                    <option value="force_push_protected">Force Push to Protected Branch</option>
                    <option value="fork_then_mass_push">Fork + Massive Push</option>
                    <option value="new_account">New Account Access</option>
                    <option value="auth_failures">Failed Auth Attempts</option>
                    <option value="webhook_tampering">Webhook Tampering</option>
                    <option value="public_repo">Repository Made Public</option>
                    <option value="branch_protection_bypass">Branch Protection Bypass</option>
                    <option value="tag_release">Tag/Release Created</option>
                    <option value="delete_branch">Branch Deleted</option>
                    <option value="member_added">Member Added</option>
                    <option value="secret_exposure">Secret Exposure</option>
                  </select>
                </div>

                <div>
                  <label className="block text-sm font-medium text-fg-tertiary mb-1" htmlFor="lbl-severity">
                    Severity <span className="text-danger">*</span>
                  </label>
                  <select
                    className="input select"
                    value={formData.severity}
                    onChange={(e) => setFormData({ ...formData, severity: e.target.value as 'LOW' | 'MED' | 'HIGH' | 'CRIT' })}
                    required id="lbl-severity">
                    <option value="LOW">LOW - Log only</option>
                    <option value="MED">MED - Slack</option>
                    <option value="HIGH">HIGH - Slack + Teams + Email</option>
                    <option value="CRIT">CRIT - All + SMS</option>
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-sm font-medium text-fg-tertiary mb-1" htmlFor="lbl-threshold">
                    Threshold <span className="text-danger">*</span>
                  </label>
                  <input
                    type="number"
                    className="input"
                    value={formData.threshold}
                    onChange={(e) => setFormData({ ...formData, threshold: Number(e.target.value) })}
                    min="1"
                    required id="lbl-threshold" />
                </div>

                <div>
                  <label className="block text-sm font-medium text-fg-tertiary mb-1" htmlFor="lbl-window-seconds">
                    Window (seconds) <span className="text-danger">*</span>
                  </label>
                  <input
                    type="number"
                    className="input"
                    value={formData.window_seconds}
                    onChange={(e) => setFormData({ ...formData, window_seconds: Number(e.target.value) })}
                    min="0"
                    required id="lbl-window-seconds" />
                  <p className="text-xs text-fg-tertiary mt-1">
                    0 = no time window (instant trigger)
                  </p>
                </div>
              </div>
            </form>
            <div className="modal-footer">
              <button type="button" className="btn-secondary" onClick={closeModal}>
                Cancel
              </button>
              <button type="submit" form="rule-form" className="btn-primary">
                <Save className="w-4 h-4 mr-2" />
                {editingRule ? 'Save Changes' : 'Create Rule'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default Rules;