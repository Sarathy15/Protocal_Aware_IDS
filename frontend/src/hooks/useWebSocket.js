import { useEffect, useRef, useState } from 'react';

export function useEventWebSocket(onMessage) {
  const [connected, setConnected] = useState(false);
  const cbRef = useRef(onMessage);
  cbRef.current = onMessage;

  useEffect(() => {
    let ws;
    let retryTimer;
    let closedByUser = false;

    const connect = () => {
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const url = `${proto}//${window.location.host}/ws/events`;
      ws = new WebSocket(url);

      ws.onopen = () => setConnected(true);
      ws.onclose = () => {
        setConnected(false);
        if (!closedByUser) {
          retryTimer = setTimeout(connect, 3000);
        }
      };
      ws.onerror = () => ws.close();
      ws.onmessage = (evt) => {
        try {
          const parsed = JSON.parse(evt.data);
          cbRef.current?.(parsed);
        } catch {
          // ignore malformed frames
        }
      };
    };

    connect();
    return () => {
      closedByUser = true;
      clearTimeout(retryTimer);
      ws?.close();
    };
  }, []);

  return connected;
}

