import React, { useState } from 'react';
import {
  ActivityIndicator,
  KeyboardAvoidingView,
  Platform,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  TouchableOpacity,
  View,
} from 'react-native';

import { errorMessage } from '../api';
import { ClientSettings, saveSettings } from '../settings';

type Props = {
  initialSettings: ClientSettings;
  onSave: (settings: ClientSettings) => void;
  onCancel: () => void;
};

export function SettingsScreen({ initialSettings, onSave, onCancel }: Props) {
  const [apiBaseUrl, setApiBaseUrl] = useState(initialSettings.apiBaseUrl);
  const [token, setToken] = useState(initialSettings.token);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');

  const save = async () => {
    setSaving(true);
    setError('');
    try {
      onSave(await saveSettings({ apiBaseUrl, token }));
    } catch (saveError: unknown) {
      setError(errorMessage(saveError));
    } finally {
      setSaving(false);
    }
  };

  return (
    <KeyboardAvoidingView
      style={styles.container}
      behavior={Platform.OS === 'ios' ? 'padding' : undefined}
    >
      <View style={styles.header}>
        <TouchableOpacity onPress={onCancel} disabled={saving}>
          <Text style={styles.cancelText}>Cancel</Text>
        </TouchableOpacity>
        <Text style={styles.title}>Connection settings</Text>
        <View style={styles.headerSpacer} />
      </View>
      <ScrollView contentContainerStyle={styles.content} keyboardShouldPersistTaps="handled">
        <Text style={styles.label}>Dashboard API URL</Text>
        <TextInput
          autoCapitalize="none"
          autoCorrect={false}
          keyboardType="url"
          onChangeText={setApiBaseUrl}
          placeholder="http://192.168.1.20:8080"
          style={styles.input}
          value={apiBaseUrl}
        />
        <Text style={styles.help}>
          Use the computer&apos;s LAN address on a physical device. Do not append /api/findings.
        </Text>

        <Text style={styles.label}>Bearer token</Text>
        <TextInput
          autoCapitalize="none"
          autoComplete="off"
          autoCorrect={false}
          onChangeText={setToken}
          placeholder="Enter a viewer or analyst token"
          secureTextEntry
          style={styles.input}
          value={token}
        />
        <Text style={styles.help}>
          Stored with Expo SecureStore. An analyst token is required for triage; leave this blank
          only if your server permits unauthenticated viewing.
        </Text>

        {error ? <Text style={styles.error}>{error}</Text> : null}

        <TouchableOpacity
          disabled={saving}
          onPress={() => void save()}
          style={[styles.saveButton, saving && styles.disabledButton]}
        >
          {saving ? (
            <ActivityIndicator color="#ffffff" />
          ) : (
            <Text style={styles.saveText}>Save and reconnect</Text>
          )}
        </TouchableOpacity>
      </ScrollView>
    </KeyboardAvoidingView>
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
  title: {
    color: '#ffffff',
    fontSize: 18,
    fontWeight: '700',
  },
  cancelText: {
    color: '#ffffff',
    fontSize: 15,
    paddingVertical: 4,
  },
  headerSpacer: {
    width: 48,
  },
  content: {
    padding: 20,
  },
  label: {
    color: '#0f172a',
    fontSize: 15,
    fontWeight: '600',
    marginBottom: 8,
    marginTop: 12,
  },
  input: {
    backgroundColor: '#ffffff',
    borderColor: '#cbd5e1',
    borderRadius: 8,
    borderWidth: 1,
    color: '#0f172a',
    fontSize: 16,
    padding: 12,
  },
  help: {
    color: '#64748b',
    fontSize: 13,
    lineHeight: 19,
    marginBottom: 16,
    marginTop: 8,
  },
  error: {
    backgroundColor: '#fef2f2',
    borderRadius: 8,
    color: '#b91c1c',
    lineHeight: 20,
    marginVertical: 12,
    padding: 12,
  },
  saveButton: {
    alignItems: 'center',
    backgroundColor: '#2563eb',
    borderRadius: 8,
    marginTop: 16,
    minHeight: 48,
    justifyContent: 'center',
    padding: 12,
  },
  disabledButton: {
    opacity: 0.65,
  },
  saveText: {
    color: '#ffffff',
    fontSize: 16,
    fontWeight: '600',
  },
});
