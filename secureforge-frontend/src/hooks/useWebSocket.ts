"use client";

import { useEffect, useRef, useState, useCallback } from "react";

import {
  createEventBatcher,
  LIVE_EVENT_BATCH_MS,
  LIVE_EVENT_WINDOW,
  trimNewest,
} from "@/lib/liveEventWindow";
import type { EventBatcher } from "@/lib/liveEventWindow";

export function useWebSocket(url: string, options?: { batchMs?: number; maxMessages?: number }) {
  const batchMs = options?.batchMs ?? LIVE_EVENT_BATCH_MS;
  const maxMessages = options?.maxMessages ?? LIVE_EVENT_WINDOW;
  const [messageState, setMessageState] = useState<{ messages: any[]; dropped: boolean }>({ messages: [], dropped: false });
  const [connected, setConnected] = useState(false);

  const socketRef = useRef<WebSocket | null>(null);
  const retryDelay = useRef<number>(1000);
  const retryTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const unmounted = useRef(false);
  const batcherRef = useRef<EventBatcher<any> | null>(null);

  const connect = useCallback(() => {
    if (!url || unmounted.current) return;

    try {
      const socket = new WebSocket(url);
      socketRef.current = socket;

      socket.onopen = () => {
        if (unmounted.current || socketRef.current !== socket) return;
        console.log("[SecureForge] WebSocket Connected");
        setConnected(true);
        retryDelay.current = 1000; // reset backoff on successful connect
      };

      socket.onmessage = (event) => {
        if (unmounted.current || socketRef.current !== socket) return;
        const batcher = batcherRef.current;
        if (!batcher) return;
        try {
          const payload = JSON.parse(event.data);
          if (payload.type === "ping") return;
          batcher.push(payload);
        } catch {
          batcher.push({
            type: "raw_event",
            payload: event.data,
            timestamp: new Date().toISOString(),
          });
        }
      };

      socket.onerror = (error) => {
        if (socketRef.current !== socket) return;
        console.error("[SecureForge] WebSocket Error", error);
      };

      socket.onclose = () => {
        if (unmounted.current || socketRef.current !== socket) return;
        console.log(`[SecureForge] WebSocket Closed — retrying in ${retryDelay.current}ms`);
        setConnected(false);

        // Exponential backoff: 1s → 2s → 4s → 8s → 16s → max 30s
        retryTimer.current = setTimeout(() => {
          retryTimer.current = null;
          if (!unmounted.current) {
            retryDelay.current = Math.min(retryDelay.current * 2, 30000);
            connect();
          }
        }, retryDelay.current);
      };
    } catch (err) {
      console.error("[SecureForge] WebSocket failed to construct:", err);
    }
  }, [url]);

  useEffect(() => {
    unmounted.current = false;
    const batcher = createEventBatcher<any>(
      (batch, droppedPending) => {
        if (unmounted.current) return;
        setMessageState((prev) => {
          const merged = [...prev.messages, ...batch];
          const messages = trimNewest(merged, maxMessages);
          return { messages, dropped: prev.dropped || droppedPending > 0 || messages.length < merged.length };
        });
      },
      { batchMs, maxPending: maxMessages }
    );
    batcherRef.current = batcher;
    connect();

    return () => {
      unmounted.current = true;
      if (retryTimer.current) clearTimeout(retryTimer.current);
      retryTimer.current = null;
      socketRef.current?.close();
      socketRef.current = null;
      batcher.dispose();
      batcherRef.current = null;
    };
  }, [connect, batchMs, maxMessages]);

  return { connected, messages: messageState.messages, dropped: messageState.dropped };
}
