export type EventItem = {
  id?: string;
  type?: string;
  timestamp?: string;
  payload?: Record<string, any>;
  severity?: string;
  source?: string;
};

export type RowLayout = { key: string; top: number; height: number };

export type ScrollAnchor = { key: string; offset: number };

export type ScrollMetrics = { scrollTop: number; scrollHeight: number; clientHeight: number };

export type LiveWindow = { events: EventItem[]; totalCount: number; evictedCount: number };

export type EventBatcher<T> = { push: (item: T) => void; dispose: () => void };

export type EventBatchFlush<T> = (batch: T[], dropped: number) => void;

export const LIVE_EVENT_WINDOW = 200;
export const LIVE_EVENT_BATCH_MS = 100;
export const BOTTOM_THRESHOLD_PX = 24;

export function eventKey(event: EventItem): string {
  return (
    event.id ||
    `${event.timestamp || ""}-${event.type || ""}-${JSON.stringify(event.payload || {})}`
  );
}

export function dedupeEvents(events: EventItem[]): EventItem[] {
  const seen = new Set<string>();
  const result: EventItem[] = [];

  for (const event of events) {
    const key = eventKey(event);
    if (seen.has(key)) continue;
    seen.add(key);
    result.push(event);
  }

  return result;
}

export function sortEventsByTimestamp(events: EventItem[]): EventItem[] {
  return [...events].sort((a, b) => {
    const at = new Date(a.timestamp || 0).getTime();
    const bt = new Date(b.timestamp || 0).getTime();
    return at - bt;
  });
}

export function trimNewest<T>(items: T[], maxItems: number): T[] {
  if (maxItems <= 0) return [];
  return items.length > maxItems ? items.slice(items.length - maxItems) : items;
}

export function buildLiveWindow(recentEvents: EventItem[], liveEvents: EventItem[], maxEvents = LIVE_EVENT_WINDOW): LiveWindow {
  const merged = sortEventsByTimestamp(dedupeEvents([...recentEvents, ...liveEvents]));
  const events = trimNewest(merged, maxEvents);
  return {
    events,
    totalCount: merged.length,
    evictedCount: merged.length - events.length,
  };
}

export function isAtBottom(metrics: ScrollMetrics, threshold = BOTTOM_THRESHOLD_PX): boolean {
  return metrics.scrollHeight - metrics.scrollTop - metrics.clientHeight <= threshold;
}

export function findVisibleAnchor(rows: RowLayout[], scrollTop: number): ScrollAnchor | null {
  for (const row of rows) {
    if (row.top + row.height > scrollTop) {
      return { key: row.key, offset: row.top - scrollTop };
    }
  }
  return null;
}

export function resolveAnchorScrollTop(rows: RowLayout[], anchor: ScrollAnchor | null): { scrollTop: number; anchorEvicted: boolean } {
  if (!anchor) return { scrollTop: 0, anchorEvicted: false };
  const row = rows.find((candidate) => candidate.key === anchor.key);
  if (!row) return { scrollTop: 0, anchorEvicted: true };
  return { scrollTop: Math.max(0, row.top - anchor.offset), anchorEvicted: false };
}

export function createEventBatcher<T>(flush: EventBatchFlush<T>, options: { batchMs?: number; maxPending?: number } = {}): EventBatcher<T> {
  const batchMs = options.batchMs ?? LIVE_EVENT_BATCH_MS;
  const maxPending = options.maxPending ?? LIVE_EVENT_WINDOW;
  let pending: T[] = [];
  let dropped = 0;
  let timer: ReturnType<typeof setTimeout> | null = null;
  let disposed = false;

  const flushPending = () => {
    timer = null;
    if (disposed || pending.length === 0) return;
    const batch = pending;
    const droppedSinceLastFlush = dropped;
    pending = [];
    dropped = 0;
    flush(batch, droppedSinceLastFlush);
  };

  return {
    push(item) {
      if (disposed) return;
      const next = [...pending, item];
      pending = trimNewest(next, maxPending);
      dropped += next.length - pending.length;
      if (timer === null) {
        timer = setTimeout(flushPending, batchMs);
      }
    },
    dispose() {
      disposed = true;
      if (timer !== null) clearTimeout(timer);
      timer = null;
      pending = [];
      dropped = 0;
    },
  };
}
