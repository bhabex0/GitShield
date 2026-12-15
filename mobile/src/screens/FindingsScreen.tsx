import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  ActivityIndicator,
  FlatList,
  RefreshControl,
  StyleSheet,
  Text,
  TouchableOpacity,
  View,
} from 'react-native';

import { errorMessage, fetchFindings, Finding } from '../api';
import { ClientSettings } from '../settings';

type Props = {
  settings: ClientSettings;
  onOpenSettings: () => void;
  onSelectFinding: (finding: Finding) => void;
};

type SeverityStyle = {
  backgroundColor: string;
  color: string;
};

const SEVERITY_STYLES: Record<string, SeverityStyle> = {
  critical: { backgroundColor: '#b91c1c', color: '#ffffff' },
  high: { backgroundColor: '#c2410c', color: '#ffffff' },
  medium: { backgroundColor: '#d97706', color: '#ffffff' },
  low: { backgroundColor: '#15803d', color: '#ffffff' },
  unknown: { backgroundColor: '#64748b', color: '#ffffff' },
};

function severityStyle(severity?: string | null): SeverityStyle {
  return SEVERITY_STYLES[(severity || 'unknown').toLowerCase()] || SEVERITY_STYLES.unknown;
}

function timestamp(value?: string | null): string {
  return value ? value.replace('T', ' ').substring(0, 16) : 'Unknown time';
}

export function FindingsScreen({ settings, onOpenSettings, onSelectFinding }: Props) {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');
  const requestId = useRef(0);

  const loadFindings = useCallback(
    async (pullRefresh = false) => {
      const currentRequest = ++requestId.current;
      if (pullRefresh) {
        setRefreshing(true);
      } else {
        setLoading(true);
      }
      setError('');

      try {
        const response = await fetchFindings(settings);
        if (requestId.current !== currentRequest) return;
        const items = response.items || response.findings || [];
        setFindings(items);
        setTotal(typeof response.total === 'number' ? response.total : items.length);
      } catch (loadError: unknown) {
        if (requestId.current === currentRequest) setError(errorMessage(loadError));
      } finally {
        if (requestId.current === currentRequest) {
          setLoading(false);
          setRefreshing(false);
        }
      }
    },
    [settings],
  );

  useEffect(() => {
    void loadFindings();
    return () => {
      requestId.current += 1;
    };
  }, [loadFindings]);

  const renderItem = ({ item }: { item: Finding }) => {
    const badge = severityStyle(item.severity);
    return (
      <TouchableOpacity
        accessibilityRole="button"
        accessibilityLabel={`Open finding ${item.rule_name || item.id}`}
        style={styles.item}
        onPress={() => onSelectFinding(item)}
      >
        <View style={styles.row}>
          <View style={[styles.severityBadge, { backgroundColor: badge.backgroundColor }]}>
            <Text style={[styles.severityText, { color: badge.color }]}>
              {(item.severity || 'unknown').toUpperCase()}
            </Text>
          </View>
          <Text style={styles.timestamp}>{timestamp(item.first_seen_at)}</Text>
        </View>
        <Text style={styles.ruleText}>{item.rule_name || 'Unnamed finding'}</Text>
        <Text style={styles.fileText} numberOfLines={2}>
          {item.file_path || 'No file path supplied'}
        </Text>
        <View style={styles.metaRow}>
          <Text style={styles.metaText}>{item.github_username || 'Unknown user'}</Text>
          <Text style={styles.metaText}>{item.repo_full_name || 'Unknown repository'}</Text>
          <Text style={styles.statusText}>{item.status || 'new'}</Text>
        </View>
      </TouchableOpacity>
    );
  };

  if (loading && findings.length === 0 && !refreshing) {
    return (
      <View style={styles.loadingContainer}>
        <ActivityIndicator size="large" color="#2563eb" />
        <Text style={styles.loadingText}>Loading findings…</Text>
      </View>
    );
  }

  return (
    <View style={styles.container}>
      <View style={styles.header}>
        <View style={styles.headerText}>
          <Text style={styles.title}>GitShield Findings</Text>
          <Text style={styles.subtitle}>
            {findings.length} loaded{total > findings.length ? ` of ${total}` : ''}
          </Text>
        </View>
        <TouchableOpacity accessibilityRole="button" onPress={onOpenSettings}>
          <Text style={styles.settingsText}>Settings</Text>
        </TouchableOpacity>
      </View>

      {error ? (
        <View style={styles.errorContainer}>
          <Text style={styles.errorText}>{error}</Text>
          <TouchableOpacity style={styles.retryButton} onPress={() => void loadFindings()}>
            <Text style={styles.retryText}>Retry</Text>
          </TouchableOpacity>
        </View>
      ) : null}

      <FlatList
        data={findings}
        renderItem={renderItem}
        keyExtractor={(item) => String(item.id)}
        contentContainerStyle={findings.length === 0 ? styles.emptyList : styles.list}
        refreshControl={
          <RefreshControl
            refreshing={refreshing}
            onRefresh={() => void loadFindings(true)}
            colors={['#2563eb']}
            tintColor="#2563eb"
          />
        }
        ListEmptyComponent={
          error ? null : (
            <View style={styles.emptyContainer}>
              <Text style={styles.emptyText}>No findings</Text>
              <Text style={styles.emptySubtext}>All clear! No data leakage was returned.</Text>
            </View>
          )
        }
      />
    </View>
  );
}

const styles = StyleSheet.create({
  container: {
    flex: 1,
    backgroundColor: '#f1f5f9',
  },
  loadingContainer: {
    flex: 1,
    alignItems: 'center',
    justifyContent: 'center',
    backgroundColor: '#f1f5f9',
  },
  loadingText: {
    color: '#475569',
    marginTop: 12,
  },
  header: {
    alignItems: 'center',
    backgroundColor: '#1d4ed8',
    flexDirection: 'row',
    justifyContent: 'space-between',
    padding: 16,
  },
  headerText: {
    flex: 1,
  },
  title: {
    color: '#ffffff',
    fontSize: 24,
    fontWeight: '700',
  },
  subtitle: {
    color: '#dbeafe',
    fontSize: 13,
    marginTop: 4,
  },
  settingsText: {
    color: '#ffffff',
    fontSize: 15,
    fontWeight: '600',
    padding: 8,
  },
  list: {
    paddingVertical: 8,
  },
  emptyList: {
    flexGrow: 1,
  },
  item: {
    backgroundColor: '#ffffff',
    borderColor: '#e2e8f0',
    borderRadius: 10,
    borderWidth: 1,
    marginHorizontal: 12,
    marginVertical: 5,
    padding: 16,
  },
  row: {
    alignItems: 'center',
    flexDirection: 'row',
    justifyContent: 'space-between',
    marginBottom: 10,
  },
  severityBadge: {
    borderRadius: 5,
    minWidth: 72,
    paddingHorizontal: 8,
    paddingVertical: 4,
  },
  severityText: {
    fontSize: 11,
    fontWeight: '700',
    textAlign: 'center',
  },
  timestamp: {
    color: '#64748b',
    fontSize: 11,
  },
  ruleText: {
    color: '#0f172a',
    fontSize: 16,
    fontWeight: '600',
    marginBottom: 5,
  },
  fileText: {
    color: '#475569',
    fontFamily: 'monospace',
    fontSize: 13,
    marginBottom: 10,
  },
  metaRow: {
    flexDirection: 'row',
    flexWrap: 'wrap',
  },
  metaText: {
    color: '#64748b',
    fontSize: 11,
    marginBottom: 4,
    marginRight: 10,
  },
  statusText: {
    color: '#1d4ed8',
    fontSize: 11,
    fontWeight: '600',
  },
  errorContainer: {
    alignItems: 'center',
    backgroundColor: '#fef2f2',
    borderBottomColor: '#fecaca',
    borderBottomWidth: 1,
    flexDirection: 'row',
    padding: 12,
  },
  errorText: {
    color: '#b91c1c',
    flex: 1,
    fontSize: 13,
    lineHeight: 19,
  },
  retryButton: {
    marginLeft: 12,
    padding: 8,
  },
  retryText: {
    color: '#1d4ed8',
    fontWeight: '700',
  },
  emptyContainer: {
    alignItems: 'center',
    flex: 1,
    justifyContent: 'center',
    padding: 32,
  },
  emptyText: {
    color: '#475569',
    fontSize: 20,
    fontWeight: '600',
    marginBottom: 8,
  },
  emptySubtext: {
    color: '#64748b',
    fontSize: 14,
    textAlign: 'center',
  },
});
