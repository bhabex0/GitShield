import React, { useState } from 'react';
import {
  ActivityIndicator,
  ScrollView,
  StyleSheet,
  Text,
  TouchableOpacity,
  View,
} from 'react-native';

import { errorMessage, Finding, TriageStatus, triageFinding } from '../api';
import { ClientSettings } from '../settings';

type Props = {
  finding: Finding;
  settings: ClientSettings;
  onBack: () => void;
  onUpdated: (finding: Finding) => void;
};

function display(value: string | number | null | undefined): string {
  return value === null || value === undefined || value === '' ? '—' : String(value);
}

function DetailRow({ label, value }: { label: string; value: string | number | null | undefined }) {
  return (
    <View style={styles.detailRow}>
      <Text style={styles.detailLabel}>{label}</Text>
      <Text selectable style={styles.detailValue}>
        {display(value)}
      </Text>
    </View>
  );
}

const TRIAGE_ACTIONS: Array<{ status: TriageStatus; label: string }> = [
  { status: 'triaged', label: 'Mark triaged' },
  { status: 'false_positive', label: 'False positive' },
  { status: 'remediated', label: 'Remediated' },
];

export function FindingDetailScreen({ finding, settings, onBack, onUpdated }: Props) {
  const [currentFinding, setCurrentFinding] = useState(finding);
  const [pendingStatus, setPendingStatus] = useState<TriageStatus | null>(null);
  const [error, setError] = useState('');
  const [confirmation, setConfirmation] = useState('');

  const updateStatus = async (status: TriageStatus) => {
    setPendingStatus(status);
    setError('');
    setConfirmation('');
    try {
      const newStatus = await triageFinding(currentFinding.id, status, settings);
      const updated = { ...currentFinding, status: newStatus };
      setCurrentFinding(updated);
      onUpdated(updated);
      setConfirmation(`Status updated to ${newStatus}.`);
    } catch (triageError: unknown) {
      setError(errorMessage(triageError));
    } finally {
      setPendingStatus(null);
    }
  };

  return (
    <View style={styles.container}>
      <View style={styles.header}>
        <TouchableOpacity onPress={onBack} disabled={pendingStatus !== null}>
          <Text style={styles.backText}>‹ Back</Text>
        </TouchableOpacity>
        <Text style={styles.headerTitle}>Finding detail</Text>
        <View style={styles.headerSpacer} />
      </View>
      <ScrollView contentContainerStyle={styles.content}>
        <Text style={styles.severity}>{(currentFinding.severity || 'unknown').toUpperCase()}</Text>
        <Text style={styles.title}>{currentFinding.rule_name || 'Unnamed finding'}</Text>
        <Text style={styles.filePath}>{currentFinding.file_path || 'No file path supplied'}</Text>

        <View style={styles.card}>
          <DetailRow label="Status" value={currentFinding.status} />
          <DetailRow label="Category" value={currentFinding.category} />
          <DetailRow label="Repository" value={currentFinding.repo_full_name} />
          <DetailRow label="GitHub user" value={currentFinding.github_username} />
          <DetailRow label="Company user" value={currentFinding.company_user_id} />
          <DetailRow label="Rule ID" value={currentFinding.rule_id} />
          <DetailRow label="Risk score" value={currentFinding.risk_score} />
          <DetailRow label="Matches" value={currentFinding.match_count} />
          <DetailRow label="First seen" value={currentFinding.first_seen_at} />
          <DetailRow label="Last seen" value={currentFinding.last_seen_at} />
          <DetailRow label="Commit" value={currentFinding.commit_sha} />
          <DetailRow label="SHA-256" value={currentFinding.file_hash_sha256} />
          <DetailRow label="Fingerprint" value={currentFinding.finding_fingerprint} />
        </View>

        <Text style={styles.sectionTitle}>Redacted evidence</Text>
        <Text selectable style={styles.evidence}>
          {display(currentFinding.evidence_redacted)}
        </Text>

        <Text style={styles.sectionTitle}>Triage</Text>
        {settings.token ? (
          <>
            <Text style={styles.help}>These actions require a token with analyst permissions.</Text>
            <View style={styles.actions}>
              {TRIAGE_ACTIONS.map((action) => (
                <TouchableOpacity
                  disabled={pendingStatus !== null}
                  key={action.status}
                  onPress={() => void updateStatus(action.status)}
                  style={[styles.actionButton, pendingStatus !== null && styles.disabledButton]}
                >
                  {pendingStatus === action.status ? (
                    <ActivityIndicator color="#ffffff" />
                  ) : (
                    <Text style={styles.actionText}>{action.label}</Text>
                  )}
                </TouchableOpacity>
              ))}
            </View>
          </>
        ) : (
          <Text style={styles.help}>Add an analyst token in Settings to enable triage.</Text>
        )}
        {error ? <Text style={styles.error}>{error}</Text> : null}
        {confirmation ? <Text style={styles.confirmation}>{confirmation}</Text> : null}
      </ScrollView>
    </View>
  );
}

const styles = StyleSheet.create({
  container: {
    backgroundColor: '#f8fafc',
    flex: 1,
  },
  header: {
    alignItems: 'center',
    backgroundColor: '#1d4ed8',
    flexDirection: 'row',
    justifyContent: 'space-between',
    padding: 16,
  },
  backText: {
    color: '#ffffff',
    fontSize: 17,
    // the target itself is what is tapped, so it has to clear the 24 px
    // minimum even though the type stays small
    paddingVertical: 4,
  },
  headerTitle: {
    color: '#ffffff',
    fontSize: 18,
    fontWeight: '700',
  },
  headerSpacer: {
    width: 52,
  },
  content: {
    padding: 20,
  },
  severity: {
    color: '#b91c1c',
    fontSize: 12,
    fontWeight: '700',
    letterSpacing: 1,
    marginBottom: 6,
  },
  title: {
    color: '#0f172a',
    fontSize: 24,
    fontWeight: '700',
    marginBottom: 8,
  },
  filePath: {
    color: '#475569',
    fontFamily: 'monospace',
    fontSize: 14,
    lineHeight: 20,
    marginBottom: 20,
  },
  card: {
    backgroundColor: '#ffffff',
    borderColor: '#e2e8f0',
    borderRadius: 10,
    borderWidth: 1,
    paddingHorizontal: 14,
  },
  detailRow: {
    borderBottomColor: '#f1f5f9',
    borderBottomWidth: 1,
    paddingVertical: 11,
  },
  detailLabel: {
    color: '#64748b',
    fontSize: 12,
    marginBottom: 3,
  },
  detailValue: {
    color: '#0f172a',
    fontSize: 14,
    lineHeight: 20,
  },
  sectionTitle: {
    color: '#0f172a',
    fontSize: 17,
    fontWeight: '700',
    marginBottom: 10,
    marginTop: 24,
  },
  evidence: {
    backgroundColor: '#0f172a',
    borderRadius: 8,
    color: '#e2e8f0',
    fontFamily: 'monospace',
    fontSize: 13,
    lineHeight: 20,
    padding: 14,
  },
  help: {
    color: '#64748b',
    fontSize: 13,
    lineHeight: 19,
    marginBottom: 12,
  },
  actions: {
    gap: 8,
  },
  actionButton: {
    alignItems: 'center',
    backgroundColor: '#2563eb',
    borderRadius: 8,
    justifyContent: 'center',
    minHeight: 44,
    padding: 11,
  },
  disabledButton: {
    opacity: 0.6,
  },
  actionText: {
    color: '#ffffff',
    fontSize: 15,
    fontWeight: '600',
  },
  error: {
    backgroundColor: '#fef2f2',
    borderRadius: 8,
    color: '#b91c1c',
    lineHeight: 20,
    marginTop: 14,
    padding: 12,
  },
  confirmation: {
    backgroundColor: '#f0fdf4',
    borderRadius: 8,
    color: '#15803d',
    marginTop: 14,
    padding: 12,
  },
});
