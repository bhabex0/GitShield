import { createContext, useContext, useEffect, useState, useCallback, ReactNode } from 'react';
import { wsService } from '@/services/websocket';
import type { WebSocketMessage, Alert, WebhookEvent, DashboardStats, Config } from '@/types';

interface WebSocketContextType {
  connected: boolean;
  latestAlert: Alert | null;
  latestEvent: WebhookEvent | null;
  stats: DashboardStats | null;
  config: Config | null;
  reconnect: () => void;
}

const WebSocketContext = createContext<WebSocketContextType | undefined>(undefined);

export function WebSocketProvider({ children }: { children: ReactNode }) {
  const [connected, setConnected] = useState(false);
  const [latestAlert, setLatestAlert] = useState<Alert | null>(null);
  const [latestEvent, setLatestEvent] = useState<WebhookEvent | null>(null);
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [config, setConfig] = useState<Config | null>(null);

  useEffect(() => {
    const wsUrl = `${window.location.protocol === 'https:' ? 'wss:' : 'ws:'}//${window.location.host}/ws`;
    wsService.connect(wsUrl);

    const unsub = wsService.subscribe((msg: WebSocketMessage) => {
      switch (msg.type) {
        case 'alert':
          setLatestAlert(msg.payload as Alert);
          break;
        case 'event':
          setLatestEvent(msg.payload as WebhookEvent);
          break;
        case 'stats':
          setStats(msg.payload as DashboardStats);
          break;
        case 'config':
          setConfig(msg.payload as Config);
          break;
      }
    });

    const interval = setInterval(() => {
      setConnected(wsService.readyState === WebSocket.OPEN);
    }, 1000);

    return () => {
      unsub();
      clearInterval(interval);
      wsService.disconnect();
    };
  }, []);

  const reconnect = useCallback(() => {
    wsService.disconnect();
    const wsUrl = `${window.location.protocol === 'https:' ? 'wss:' : 'ws:'}//${window.location.host}/ws`;
    wsService.connect(wsUrl);
  }, []);

  return (
    <WebSocketContext.Provider value={{ connected, latestAlert, latestEvent, stats, config, reconnect }}>
      {children}
    </WebSocketContext.Provider>
  );
}

export function useWebSocket() {
  const ctx = useContext(WebSocketContext);
  if (!ctx) throw new Error('useWebSocket must be used within WebSocketProvider');
  return ctx;
}