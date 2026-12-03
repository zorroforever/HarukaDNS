import { useEffect, useRef, useState } from "react";
import { getStoredToken } from "./api";
import type { WsEnvelope } from "../types/api";

export type WsConnectionState = "connecting" | "connected" | "reconnecting" | "closed";

export function useLiveSocket(
  enabled: boolean,
  onEvent: (ev: WsEnvelope) => void,
  topics = "metrics,logs,pipeline,tasks"
): WsConnectionState {
  const [status, setStatus] = useState<WsConnectionState>(enabled ? "connecting" : "closed");
  const handlerRef = useRef(onEvent);
  handlerRef.current = onEvent;

  useEffect(() => {
    if (!enabled) {
      setStatus("closed");
      return;
    }

    let disposed = false;
    let socket: WebSocket | null = null;
    let retryTimer: number | null = null;
    let attempt = 0;

    const connect = () => {
      if (disposed) return;
      setStatus(attempt === 0 ? "connecting" : "reconnecting");

      const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
      const qs = new URLSearchParams({ topics });
      const jwt = getStoredToken();
      if (jwt) {
        qs.set("token", jwt);
      }
      const url = `${proto}//${window.location.host}/api/v1/ws/live?${qs.toString()}`;

      try {
        socket = new WebSocket(url);
      } catch {
        scheduleReconnect();
        return;
      }

      socket.onopen = () => {
        if (disposed) return;
        attempt = 0;
        setStatus("connected");
      };

      socket.onmessage = (msg) => {
        if (disposed || typeof msg.data !== "string") return;
        try {
          const parsed = JSON.parse(msg.data) as WsEnvelope;
          handlerRef.current(parsed);
        } catch {
          // Ignore malformed keepalive frames
        }
      };

      socket.onerror = () => {
        socket?.close();
      };

      socket.onclose = () => {
        if (disposed) return;
        scheduleReconnect();
      };
    };

    const scheduleReconnect = () => {
      if (disposed) return;
      attempt += 1;
      const delay = Math.min(15_000, 800 * Math.pow(2, Math.min(attempt - 1, 4)));
      setStatus("reconnecting");
      retryTimer = window.setTimeout(connect, delay);
    };

    connect();

    return () => {
      disposed = true;
      if (retryTimer !== null) {
        window.clearTimeout(retryTimer);
      }
      if (socket) {
        socket.onclose = null;
        socket.close();
      }
      setStatus("closed");
    };
  }, [enabled, topics]);

  return status;
}
