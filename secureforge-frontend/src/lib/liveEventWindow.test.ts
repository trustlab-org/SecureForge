import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  BOTTOM_THRESHOLD_PX,
  buildLiveWindow,
  createEventBatcher,
  dedupeEvents,
  eventKey,
  findVisibleAnchor,
  isAtBottom,
  LIVE_EVENT_BATCH_MS,
  LIVE_EVENT_WINDOW,
  resolveAnchorScrollTop,
  sortEventsByTimestamp,
  trimNewest,
} from "./liveEventWindow";
import type { EventItem } from "./liveEventWindow";

function makeEvent(n: number, overrides: Partial<EventItem> = {}): EventItem {
  return {
    type: n % 2 === 0 ? "raw_event" : "module.started",
    timestamp: new Date(Date.UTC(2026, 0, 1, 0, 0, n)).toISOString(),
    payload: { n, message: `event ${n}` },
    ...overrides,
  };
}

function numbers(events: EventItem[]): number[] {
  return events.map((event) => event.payload?.n);
}

describe("live event window", () => {
  it("deduplicates events shared between the replay snapshot and live feed", () => {
    const replay = [makeEvent(1), makeEvent(2)];
    const live = [makeEvent(2), makeEvent(3)];

    expect(numbers(dedupeEvents([...replay, ...live]))).toEqual([1, 2, 3]);
  });

  it("keeps the newest 200 deduplicated events in oldest-to-newest order", () => {
    const recent = Array.from({ length: 100 }, (_, index) => makeEvent(index + 1));
    const live = Array.from({ length: 250 }, (_, index) => makeEvent(index + 51));

    const window = buildLiveWindow(recent, [...live].reverse());

    expect(window.events).toHaveLength(LIVE_EVENT_WINDOW);
    expect(window.totalCount).toBe(300);
    expect(window.evictedCount).toBe(100);
    expect(numbers(window.events)[0]).toBe(101);
    expect(numbers(window.events)[LIVE_EVENT_WINDOW - 1]).toBe(300);

    const times = window.events.map((event) => new Date(event.timestamp ?? 0).getTime());
    expect(times).toEqual([...times].sort((a, b) => a - b));
  });

  it("merges a late replay snapshot with events already received live", () => {
    const live = [makeEvent(11), makeEvent(12)];
    const lateReplay = [makeEvent(9), makeEvent(10), makeEvent(11)];

    const window = buildLiveWindow(lateReplay, live);

    expect(numbers(window.events)).toEqual([9, 10, 11, 12]);
    expect(window.evictedCount).toBe(0);
  });

  it("drops replay events removed by a refresh while keeping live events", () => {
    const live = [makeEvent(11), makeEvent(12)];
    const firstReplay = [makeEvent(9), makeEvent(10)];
    const refreshedReplay = [makeEvent(10)];

    expect(numbers(buildLiveWindow(firstReplay, live).events)).toEqual([9, 10, 11, 12]);
    expect(numbers(buildLiveWindow(refreshedReplay, live).events)).toEqual([10, 11, 12]);
  });

  it("rolls a full window forward at constant length", () => {
    const full = Array.from({ length: LIVE_EVENT_WINDOW }, (_, index) => makeEvent(index + 1));
    const next = buildLiveWindow([], [...full, makeEvent(LIVE_EVENT_WINDOW + 1)]);

    expect(next.events).toHaveLength(LIVE_EVENT_WINDOW);
    expect(numbers(next.events)[0]).toBe(2);
    expect(numbers(next.events)[LIVE_EVENT_WINDOW - 1]).toBe(LIVE_EVENT_WINDOW + 1);
    expect(next.evictedCount).toBe(1);
  });

  it("keeps newest entries when trimming", () => {
    expect(trimNewest([1, 2, 3, 4], 2)).toEqual([3, 4]);
    expect(trimNewest([1, 2], 2)).toEqual([1, 2]);
    expect(trimNewest([1, 2], 0)).toEqual([]);
  });

  it("sorts events without mutating the input array", () => {
    const input = [makeEvent(3), makeEvent(1), makeEvent(2)];
    const sorted = sortEventsByTimestamp(input);

    expect(numbers(sorted)).toEqual([1, 2, 3]);
    expect(numbers(input)).toEqual([3, 1, 2]);
  });

  it("uses a stable key for events without an id", () => {
    const event = makeEvent(7, { type: "raw_event" });
    expect(eventKey(event)).toBe(eventKey({ ...event }));
  });
});

describe("live follow state", () => {
  it("treats positions within the bottom threshold as at the bottom", () => {
    const metrics = (scrollTop: number) => ({ scrollTop, scrollHeight: 2000, clientHeight: 650 });

    expect(isAtBottom(metrics(1350))).toBe(true);
    expect(isAtBottom(metrics(1350 - BOTTOM_THRESHOLD_PX))).toBe(true);
    expect(isAtBottom(metrics(1350 - BOTTOM_THRESHOLD_PX - 1))).toBe(false);
    expect(isAtBottom(metrics(600))).toBe(false);
  });

  it("resumes following at the bottom when the window stays at 200 rows", () => {
    const full = Array.from({ length: LIVE_EVENT_WINDOW }, (_, index) => makeEvent(index + 1));
    const rolled = buildLiveWindow([], [...full, makeEvent(LIVE_EVENT_WINDOW + 1)]);

    expect(rolled.events).toHaveLength(LIVE_EVENT_WINDOW);
    expect(isAtBottom({ scrollTop: 1350, scrollHeight: 2000, clientHeight: 650 })).toBe(true);
    expect(isAtBottom({ scrollTop: 1350 - BOTTOM_THRESHOLD_PX - 1, scrollHeight: 2000, clientHeight: 650 })).toBe(false);
  });

  it("preserves the visible event when older rows leave the window", () => {
    const before = [
      { key: "event-1", top: 24, height: 100 },
      { key: "event-2", top: 140, height: 100 },
      { key: "event-3", top: 256, height: 100 },
    ];
    const anchor = findVisibleAnchor(before, 150);
    expect(anchor).toEqual({ key: "event-2", offset: -10 });

    const after = [
      { key: "event-2", top: 24, height: 100 },
      { key: "event-3", top: 140, height: 100 },
      { key: "event-4", top: 256, height: 100 },
    ];
    expect(resolveAnchorScrollTop(after, anchor)).toEqual({ scrollTop: 34, anchorEvicted: false });
  });

  it("shows the oldest retained event when the visible event is evicted", () => {
    const before = [
      { key: "event-1", top: 24, height: 100 },
      { key: "event-2", top: 140, height: 100 },
    ];
    const anchor = findVisibleAnchor(before, 50);
    expect(anchor).toEqual({ key: "event-1", offset: -26 });

    const after = [
      { key: "event-2", top: 24, height: 100 },
      { key: "event-3", top: 140, height: 100 },
    ];
    expect(resolveAnchorScrollTop(after, anchor)).toEqual({ scrollTop: 0, anchorEvicted: true });
  });

  it("keeps the same scroll position when no older row was removed", () => {
    const rows = [
      { key: "event-1", top: 24, height: 100 },
      { key: "event-2", top: 140, height: 100 },
      { key: "event-3", top: 256, height: 100 },
    ];
    const anchor = findVisibleAnchor(rows, 150);

    expect(resolveAnchorScrollTop(rows, anchor)).toEqual({ scrollTop: 150, anchorEvicted: false });
    expect(findVisibleAnchor(rows, 400)).toBeNull();
    expect(resolveAnchorScrollTop(rows, null)).toEqual({ scrollTop: 0, anchorEvicted: false });
  });
});

describe("websocket event batcher", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("flushes a burst once after 100 ms", () => {
    const flush = vi.fn();
    const batcher = createEventBatcher<number>(flush);

    batcher.push(1);
    batcher.push(2);
    batcher.push(3);
    vi.advanceTimersByTime(LIVE_EVENT_BATCH_MS - 1);
    expect(flush).not.toHaveBeenCalled();

    vi.advanceTimersByTime(1);
    expect(flush).toHaveBeenCalledTimes(1);
    expect(flush).toHaveBeenCalledWith([1, 2, 3], 0);

    batcher.push(4);
    vi.advanceTimersByTime(LIVE_EVENT_BATCH_MS);
    expect(flush).toHaveBeenCalledTimes(2);
    expect(flush).toHaveBeenLastCalledWith([4], 0);
    batcher.dispose();
  });

  it("groups messages that arrive before the pending flush", () => {
    const flush = vi.fn();
    const batcher = createEventBatcher<string>(flush);

    batcher.push("a");
    vi.advanceTimersByTime(50);
    batcher.push("b");
    vi.advanceTimersByTime(49);
    expect(flush).not.toHaveBeenCalled();
    vi.advanceTimersByTime(1);
    expect(flush).toHaveBeenCalledWith(["a", "b"], 0);
    batcher.dispose();
  });

  it("bounds pending events to the newest window entries", () => {
    const flushed: { batch: number[]; dropped: number }[] = [];
    const batcher = createEventBatcher<number>((batch, dropped) => flushed.push({ batch, dropped }), {
      maxPending: LIVE_EVENT_WINDOW,
    });

    for (let n = 1; n <= 450; n += 1) batcher.push(n);
    vi.advanceTimersByTime(LIVE_EVENT_BATCH_MS);

    expect(flushed).toHaveLength(1);
    expect(flushed[0].batch).toHaveLength(LIVE_EVENT_WINDOW);
    expect(flushed[0].batch[0]).toBe(251);
    expect(flushed[0].batch[LIVE_EVENT_WINDOW - 1]).toBe(450);
    expect(flushed[0].dropped).toBe(250);

    batcher.push(451);
    vi.advanceTimersByTime(LIVE_EVENT_BATCH_MS);
    expect(flushed[1]).toEqual({ batch: [451], dropped: 0 });
    batcher.dispose();
  });

  it("clears its timer and pending events on dispose", () => {
    const flush = vi.fn();
    const batcher = createEventBatcher<number>(flush);

    batcher.push(1);
    expect(vi.getTimerCount()).toBe(1);
    batcher.dispose();
    expect(vi.getTimerCount()).toBe(0);

    vi.advanceTimersByTime(LIVE_EVENT_BATCH_MS * 3);
    expect(flush).not.toHaveBeenCalled();
    batcher.push(2);
    vi.advanceTimersByTime(LIVE_EVENT_BATCH_MS * 3);
    expect(flush).not.toHaveBeenCalled();
  });

  it("allows custom batch windows", () => {
    const flush = vi.fn();
    const batcher = createEventBatcher<number>(flush, { batchMs: 250, maxPending: 10 });

    batcher.push(1);
    vi.advanceTimersByTime(249);
    expect(flush).not.toHaveBeenCalled();
    vi.advanceTimersByTime(1);
    expect(flush).toHaveBeenCalledWith([1], 0);
    batcher.dispose();
  });
});
