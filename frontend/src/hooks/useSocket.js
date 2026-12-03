import { useEffect, useRef, useState } from "react";
import { io } from "socket.io-client";

export function useSocket(enabled, handlers = {}) {
  const [connected, setConnected] = useState(false);
  const handlersRef = useRef(handlers);
  handlersRef.current = handlers;

  useEffect(() => {
    if (!enabled) {
      setConnected(false);
      return undefined;
    }

    const socket = io("/", {
      transports: ["websocket", "polling"],
      reconnectionDelay: 1500,
    });

    socket.on("connect", () => setConnected(true));
    socket.on("disconnect", () => setConnected(false));

    socket.on("packet_batch", (payload) => {
      handlersRef.current.onPacketBatch?.(payload);
    });
    socket.on("threat_alert", (payload) => {
      handlersRef.current.onThreatAlert?.(payload);
    });
    socket.on("incident_update", (payload) => {
      handlersRef.current.onIncidentUpdate?.(payload);
    });
    socket.on("monitoring_status", (payload) => {
      handlersRef.current.onMonitoringStatus?.(payload);
    });

    return () => {
      socket.disconnect();
    };
  }, [enabled]);

  return { connected };
}
