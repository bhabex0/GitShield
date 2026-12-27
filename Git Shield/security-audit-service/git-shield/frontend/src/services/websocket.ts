import type { WebSocketMessage } from '@/types';

type MessageHandler = (msg: WebSocketMessage) => void;

const DEFAULT_MAX_RECONNECT_ATTEMPTS = 10;

class WebSocketService {
  private ws: WebSocket | null = null;
  private handlers: Set<MessageHandler> = new Set();
  private reconnectAttempts = 0;
  private maxReconnectAttempts = DEFAULT_MAX_RECONNECT_ATTEMPTS;
  private reconnectDelay = 1000;
  private url = '';
  /** Set while a close is intentional so no reconnect is scheduled for it. */
  private closingIntentionally = false;
  /** Monotonic id: only the newest socket may drive state or reconnect. */
  private generation = 0;

  connect(url: string) {
    this.url = url;
    this.closingIntentionally = false;
    // A fresh connection restores the reconnect budget. Without this a single
    // `disconnect()` (for example the React StrictMode unmount/remount, or the
    // manual "Reconnect" button) would permanently disable live updates.
    this.maxReconnectAttempts = DEFAULT_MAX_RECONNECT_ATTEMPTS;

    const generation = ++this.generation;
    const socket = new WebSocket(url);
    this.ws = socket;

    socket.onopen = () => {
      if (generation !== this.generation) return;
      console.log('WebSocket connected');
      this.reconnectAttempts = 0;
    };

    socket.onmessage = (event) => {
      if (generation !== this.generation) return;
      try {
        const msg: WebSocketMessage = JSON.parse(event.data);
        this.handlers.forEach((handler) => handler(msg));
      } catch (err) {
        console.error('Failed to parse WS message:', err);
      }
    };

    socket.onclose = () => {
      if (generation !== this.generation) return;
      console.log('WebSocket disconnected');
      this.scheduleReconnect();
    };

    socket.onerror = (err) => {
      if (generation !== this.generation) return;
      // An intentional close reports an error event in some browsers; that is
      // not a failure of the connection and must not pollute the console.
      if (this.closingIntentionally) return;
      console.error('WebSocket error:', err);
    };
  }

  private scheduleReconnect() {
    if (this.closingIntentionally) return;
    if (this.reconnectAttempts >= this.maxReconnectAttempts) {
      console.error('Max reconnect attempts reached');
      return;
    }

    const delay = this.reconnectDelay * Math.pow(2, this.reconnectAttempts);
    this.reconnectAttempts++;

    setTimeout(() => {
      if (this.closingIntentionally) return;
      console.log(`Reconnecting... (attempt ${this.reconnectAttempts})`);
      this.connect(this.url);
    }, delay);
  }

  disconnect() {
    this.closingIntentionally = true;
    // Invalidate the current socket so its late close/error events are ignored.
    this.generation++;
    const socket = this.ws;
    this.ws = null;
    if (socket) {
      socket.onopen = null;
      socket.onmessage = null;
      socket.onclose = null;
      socket.onerror = null;
      if (socket.readyState === WebSocket.OPEN || socket.readyState === WebSocket.CONNECTING) {
        socket.close();
      }
    }
    this.reconnectAttempts = 0;
  }

  subscribe(handler: MessageHandler) {
    this.handlers.add(handler);
    return () => this.handlers.delete(handler);
  }

  send(data: unknown) {
    this.ws?.send(JSON.stringify(data));
  }

  get readyState() {
    return this.ws?.readyState ?? WebSocket.CLOSED;
  }
}

export const wsService = new WebSocketService();
