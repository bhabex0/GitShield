/**
 * GitShield Mobile - Findings Screen
 * Displays data leakage findings for IRM triage on mobile.
 */

import React, { useState, useEffect } from 'react';
import {
  View,
  Text,
  FlatList,
  TouchableOpacity,
  StyleSheet,
  ActivityIndicator,
  RefreshControl,
  Alert,
  Platform
} from 'react-native';
import axios from 'axios';

const API_BASE = process.env.EXPO_PUBLIC_API_BASE || 'http://127.0.0.1:8000';

type Finding = {
  id: string;
  severity: string;
  rule_name: string;
  category: string;
  file_path: string;
  github_username: string;
  repo_full_name: string;
  file_hash_sha256: string;
  first_seen_at: string;
  status: string;
};

type SeverityColor = {
  backgroundColor: string;
  color: string;
};

const SEVERITY_STYLES: Record<string, SeverityColor> = {
  critical: { backgroundColor: '#FF0000', color: '#FFFFFF' },
  high: { backgroundColor: '#FF8C00', color: '#FFFFFF' },
  medium: { backgroundColor: '#FFA500', color: '#FFFFFF' },
  low: { backgroundColor: '#00FF00', color: '#000000' }
};

export const FindingsScreen = () => {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);

  const fetchFindings = async () => {
    try {
      const response = await axios.get(`${API_BASE}/api/findings?limit=50`, {
        headers: {
          'Authorization': `Bearer ${await getToken()}`
        },
        timeout: 10000
      });
      setFindings(response.data.items || []);
    } catch (error: any) {
      console.error('Failed to fetch findings:', error);
      Alert.alert('Error', 'Failed to load findings. Please check your connection.');
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  };

  const getToken = async (): Promise<string> => {
    // In production, use SecureStore
    return 'irm-analyst-token';
  };

  const renderItem = ({ item }: { item: Finding }) => {
    const severityStyle = SEVERITY_STYLES[item.severity] || SEVERITY_STYLES.low;

    return (
      <TouchableOpacity style={styles.item} onPress={() => console.log('View finding:', item.id)}>
        <View style={styles.itemContent}>
          <View style={styles.row}>
            <View style={[styles.severityBadge, { backgroundColor: severityStyle.backgroundColor }]}>
              <Text style={[styles.severityText, { color: severityStyle.color }]}>
                {item.severity.toUpperCase()}
              </Text>
            </View>
            <Text style={styles.timestamp}>{item.first_seen_at?.substring(0, 16)}</Text>
          </View>
          <View style={styles.details}>
            <Text style={styles.ruleText}>{finding.rule_name}</Text>
            <Text style={styles.fileText}>{finding.file_path}</Text>
            <View style={styles.metaRow}>
              <Text style={styles.metaText}>{finding.github_username}</Text>
              <Text style={styles.metaText}>{finding.repo_full_name.split('/')[0]}</Text>
              <Text style={styles.metaText}>{finding.file_hash_sha256?.substring(0, 8)}...</Text>
            </View>
          </View>
        </View>
      </TouchableOpacity>
    );
  };

  if (loading) {
    return (
      <View style={styles.container}>
        <ActivityIndicator size="large" color="#3b82f6" />
      </View>
    );
  }

  return (
    <View style={styles.container}>
      <View style={styles.header}>
        <Text style={styles.title}>GitShield Findings</Text>
        <Text style={styles.subtitle}>{findings.length} active findings</Text>
      </View>
      <FlatList
        data={findings}
        renderItem={renderItem}
        keyExtractor={(item) => item.id}
        refreshControl={
          <RefreshControl refreshing={refreshing} onRefresh={fetchFindings} />
        }
        ListEmptyComponent={
          <View style={styles.emptyContainer}>
            <Text style={styles.emptyText}>No findings</Text>
            <Text style={styles.emptySubtext}>All clear! No data leakage detected.</Text>
          </View>
        }
      />
    </View>
  );
};

const styles = StyleSheet.create({
  container: {
    flex: 1,
    backgroundColor: '#f5f5f5'
  },
  header: {
    padding: 16,
    backgroundColor: '#3b82f6',
    paddingTop: Platform.OS === 'ios' ? 40 : 16
  },
  title: {
    fontSize: 24,
    fontWeight: 'bold',
    color: '#FFFFFF'
  },
  subtitle: {
    fontSize: 14,
    color: '#E0E7FF',
    marginTop: 4
  },
  item: {
    backgroundColor: '#FFFFFF',
    marginHorizontal: 16,
    marginVertical: 6,
    borderRadius: 12,
    overflow: 'hidden',
    elevation: 2,
    shadowColor: '#000',
    shadowOffset: { width: 0, height: 2 },
    shadowOpacity: 0.1,
    shadowRadius: 4
  },
  itemContent: {
    padding: 16
  },
  row: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'flex-start',
    marginBottom: 8
  },
  severityBadge: {
    paddingHorizontal: 8,
    paddingVertical: 4,
    borderRadius: 6,
    minWidth: 70,
    alignItems: 'center'
  },
  severityText: {
    fontSize: 11,
    fontWeight: 'bold',
    textAlign: 'center'
  },
  timestamp: {
    fontSize: 11,
    color: '#94A3B8'
  },
  details: {
    marginTop: 8
  },
  ruleText: {
    fontSize: 15,
    fontWeight: '600',
    color: '#1E293B',
    marginBottom: 4
  },
  fileText: {
    fontSize: 13,
    color: '#475569',
    fontFamily: 'monospace',
    marginBottom: 8
  },
  metaRow: {
    flexDirection: 'row',
    flexWrap: 'wrap'
  },
  metaText: {
    fontSize: 11,
    color: '#64748B',
    marginRight: 8,
    marginBottom: 4
  },
  emptyContainer: {
    flex: 1,
    alignItems: 'center',
    justifyContent: 'center',
    padding: 32
  },
  emptyText: {
    fontSize: 18,
    fontWeight: '600',
    color: '#64748B',
    marginTop: 16
  },
  emptySubtext: {
    fontSize: 14,
    color: '#94A3B8'
  }
});