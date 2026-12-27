import Constants from 'expo-constants';
import * as SecureStore from 'expo-secure-store';
import { Platform } from 'react-native';

const API_BASE_URL_KEY = 'gitshield.apiBaseUrl';
const API_TOKEN_KEY = 'gitshield.apiToken';

export type ClientSettings = {
  apiBaseUrl: string;
  token: string;
};

const configuredBaseUrl = Constants.expoConfig?.extra?.apiBaseUrl;

export const DEFAULT_API_BASE_URL = '';

export function normalizeApiBaseUrl(value: string): string {
  const normalized = value.trim().replace(/\/+$/, '');
  if (!normalized) {
    throw new Error('Enter the dashboard API URL (e.g. https://192.168.1.20:8080).');
  }

  let url: URL;
  try {
    url = new URL(normalized);
  } catch {
    throw new Error('Enter a valid URL, for example https://192.168.1.20:8080.');
  }

  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new Error('The dashboard URL must use HTTP or HTTPS.');
  }
  if (url.username || url.password || url.search || url.hash) {
    throw new Error('The dashboard URL cannot contain credentials, a query, or a fragment.');
  }

  // Warn on cleartext HTTP — production should use HTTPS.
  if (url.protocol === 'http:' && !url.hostname.includes('localhost') && !url.hostname.includes('127.0.0.1')) {
    console.warn('GitShield: cleartext HTTP API URL exposes tokens and findings in transit. Use HTTPS in production.');
  }

  return normalized;
}

async function assertSecureStoreAvailable(): Promise<void> {
  if (Platform.OS === 'web') {
    throw new Error('Secure storage is unavailable. Use the Android or iOS app to save settings.');
  }
}

export async function loadSettings(): Promise<ClientSettings> {
  await assertSecureStoreAvailable();
  const [storedBaseUrl, storedToken] = await Promise.all([
    SecureStore.getItemAsync(API_BASE_URL_KEY),
    SecureStore.getItemAsync(API_TOKEN_KEY),
  ]);

  return {
    apiBaseUrl: storedBaseUrl || DEFAULT_API_BASE_URL,
    token: storedToken || '',
  };
}

export async function saveSettings(settings: ClientSettings): Promise<ClientSettings> {
  await assertSecureStoreAvailable();
  const normalized: ClientSettings = {
    apiBaseUrl: normalizeApiBaseUrl(settings.apiBaseUrl),
    token: settings.token.trim(),
  };

  await SecureStore.setItemAsync(API_BASE_URL_KEY, normalized.apiBaseUrl);
  if (normalized.token) {
    await SecureStore.setItemAsync(API_TOKEN_KEY, normalized.token);
  } else {
    await SecureStore.deleteItemAsync(API_TOKEN_KEY);
  }

  return normalized;
}
