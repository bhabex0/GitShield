import React, { useEffect, useState } from 'react';
import {
  ActivityIndicator,
  Platform,
  SafeAreaView,
  StatusBar as NativeStatusBar,
  StyleSheet,
  Text,
  TouchableOpacity,
  View,
} from 'react-native';
import { StatusBar } from 'expo-status-bar';

import { errorMessage, Finding } from './src/api';
import { FindingDetailScreen } from './src/screens/FindingDetailScreen';
import { FindingsScreen } from './src/screens/FindingsScreen';
import { SettingsScreen } from './src/screens/SettingsScreen';
import { ClientSettings, loadSettings } from './src/settings';

export default function App() {
  const [settings, setSettings] = useState<ClientSettings | null>(null);
  const [loadError, setLoadError] = useState('');
  const [settingsAttempt, setSettingsAttempt] = useState(0);
  const [showSettings, setShowSettings] = useState(false);
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);

  useEffect(() => {
    let active = true;
    setLoadError('');
    loadSettings()
      .then((storedSettings) => {
        if (active) setSettings(storedSettings);
      })
      .catch((error: unknown) => {
        if (active) setLoadError(errorMessage(error));
      });
    return () => {
      active = false;
    };
  }, [settingsAttempt]);

  let content: React.ReactNode;
  if (!settings) {
    content = (
      <View style={styles.centered}>
        {loadError ? (
          <>
            <Text style={styles.errorTitle}>Settings could not be loaded</Text>
            <Text style={styles.errorText}>{loadError}</Text>
            <TouchableOpacity
              style={styles.retryButton}
              onPress={() => setSettingsAttempt((attempt) => attempt + 1)}
            >
              <Text style={styles.retryText}>Try again</Text>
            </TouchableOpacity>
          </>
        ) : (
          <ActivityIndicator size="large" color="#2563eb" />
        )}
      </View>
    );
  } else if (showSettings) {
    content = (
      <SettingsScreen
        initialSettings={settings}
        onCancel={() => setShowSettings(false)}
        onSave={(savedSettings) => {
          setSettings(savedSettings);
          setSelectedFinding(null);
          setShowSettings(false);
        }}
      />
    );
  } else if (selectedFinding) {
    content = (
      <FindingDetailScreen
        finding={selectedFinding}
        settings={settings}
        onBack={() => setSelectedFinding(null)}
        onUpdated={setSelectedFinding}
      />
    );
  } else {
    content = (
      <FindingsScreen
        settings={settings}
        onOpenSettings={() => setShowSettings(true)}
        onSelectFinding={setSelectedFinding}
      />
    );
  }

  return (
    <SafeAreaView style={styles.safeArea}>
      <StatusBar style="light" />
      {content}
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  safeArea: {
    flex: 1,
    backgroundColor: '#1d4ed8',
    paddingTop: Platform.OS === 'android' ? NativeStatusBar.currentHeight : 0,
  },
  centered: {
    flex: 1,
    alignItems: 'center',
    justifyContent: 'center',
    backgroundColor: '#f1f5f9',
    padding: 32,
  },
  errorTitle: {
    color: '#0f172a',
    fontSize: 20,
    fontWeight: '700',
    marginBottom: 12,
    textAlign: 'center',
  },
  errorText: {
    color: '#b91c1c',
    fontSize: 15,
    lineHeight: 22,
    textAlign: 'center',
  },
  retryButton: {
    backgroundColor: '#2563eb',
    borderRadius: 8,
    marginTop: 20,
    paddingHorizontal: 20,
    paddingVertical: 12,
  },
  retryText: {
    color: '#ffffff',
    fontWeight: '600',
  },
});
