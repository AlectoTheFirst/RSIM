// Live mode and Pinned mode in the URL, the snapshot control of the top bar
// and the wait between 2 reads of the twin list.
import { checkCases } from "./cases";
import { describe, expect, it } from "vitest";
import type { TwinRef } from "../src/api/client";
import { changeText, clockText, reloadCause, snapshotState } from "../src/page/frame";
import { COLLECT_WATCH_MS, POLL_FAST_MS, POLL_IDLE_MS, pollDelay } from "../src/page/poll";
import { TraceRequests } from "../src/page/query";
import { deviceTopologySearch, pinOf, shownTwin, tableSearch, topologySearch, viewSearch, withPin, withTwin } from "../src/page/url";

const HELD = "snapshot-2026-11-02-090000";
const PREVIOUS = "snapshot-2026-11-02-080000";
const NEXT = "snapshot-2026-11-02-100000";

const store = (over: Partial<TwinRef> = {}): TwinRef => ({ id: "store", href: "/v1/twins/store", ...over });

describe("the mode of a URL", () => {
  it("takes a URL with no twin and a URL with the alias store as Live mode", checkCases([
    ["takes a URL with no twin and a URL with the alias store as Live mode", () => {
      expect(pinOf("")).toBeNull();
      expect(pinOf("?view=tables&table=fib")).toBeNull();
      expect(pinOf("?twin=store")).toBeNull();
      expect(pinOf("?twin=")).toBeNull();
    }],
    ["pins the page to the twin of the URL", () => {
      expect(pinOf(`?twin=${HELD}`)).toBe(HELD);
      expect(pinOf(`?view=topology&twin=${PREVIOUS}&device=r1`)).toBe(PREVIOUS);
      expect(pinOf("?twin=builtin.leaf-spine")).toBe("builtin.leaf-spine");
    }],
  ]));

  it("sets and removes the pinned twin and keeps the other parameters", () => {
    expect(withPin("?view=tables&table=fib&at=o200", HELD)).toBe(`?view=tables&table=fib&at=o200&twin=${HELD}`);
    expect(withPin(`?view=tables&twin=${PREVIOUS}&table=fib`, HELD)).toBe(`?view=tables&twin=${HELD}&table=fib`);
    expect(withPin(`?twin=${HELD}&q=qabc`, null)).toBe("?q=qabc");
    expect(withPin(`?twin=${HELD}`, null)).toBe("");
  });

  it("drops the query, the page and the opened device on a change to Live mode", () => {
    expect(withTwin(`?view=tables&twin=${PREVIOUS}&table=fib&f.device=r1&at=o200`, null)).toBe("?view=tables&table=fib&f.device=r1");
    expect(withTwin(`?view=coverage&twin=${PREVIOUS}&device=r1`, null)).toBe("?view=coverage");
    expect(withTwin("?twin=" + PREVIOUS + "&q=qabc", null)).toBe("");
  });

  it("writes no twin in the URL of a view in Live mode", () => {
    expect(viewSearch("Trace", "")).toBe("");
    expect(viewSearch("Trace", "", "", "qabc")).toBe("?q=qabc");
    expect(viewSearch("Tables", "", "?view=tables&table=fib")).toBe("?view=tables&table=fib");
    expect(topologySearch("", "qabc")).toBe("?view=topology&q=qabc");
    expect(deviceTopologySearch("", "core-01")).toBe("?view=topology&device=core-01");
    expect(tableSearch("", "functions", { device: "core-01" })).toBe("?view=tables&table=functions&f.device=core-01");
  });

  it("sends the requests of Live mode to the held snapshot, and to the alias store before the first build", checkCases([
    ["sends the requests of Live mode to the held snapshot, and to the alias store before the first build", () => {
      expect(shownTwin([store({ held: HELD, previous: PREVIOUS })], null)).toBe(HELD);
      expect(shownTwin([store({ held: null, newest: HELD })], null)).toBe("store");
      expect(shownTwin([{ id: "builtin.leaf-spine", href: "" }, store({ held: HELD })], null)).toBe(HELD);
    }],
    ["sends the requests of a pinned page to the pinned twin", () => {
      expect(shownTwin([store({ held: HELD, previous: PREVIOUS })], PREVIOUS)).toBe(PREVIOUS);
      expect(shownTwin([], PREVIOUS)).toBe(PREVIOUS);
    }],
    ["takes the first twin in Live mode with no store, and no twin with no list", () => {
      expect(shownTwin([{ id: "builtin.leaf-spine", href: "" }], null)).toBe("builtin.leaf-spine");
      expect(shownTwin([], null)).toBe("");
    }],
  ]));
});

describe("the state of the snapshot control", () => {
  it("is live in Live mode on the held snapshot", checkCases([
    ["is live in Live mode on the held snapshot", () => {
      expect(snapshotState([store({ held: HELD, newest: HELD })], null)).toBe("live");
    }],
    ["is updating in Live mode while a twin builds", () => {
      expect(snapshotState([store({ held: HELD, newest: NEXT, loading: NEXT })], null)).toBe("updating");
      expect(snapshotState([store({ held: null, newest: HELD, loading: HELD })], null)).toBe("updating");
    }],
    ["is pinned on the held snapshot and older on a snapshot before it", () => {
      const twins = [store({ held: HELD, previous: PREVIOUS })];
      expect(snapshotState(twins, HELD)).toBe("pinned");
      expect(snapshotState(twins, PREVIOUS)).toBe("older");
    }],
    ["keeps pinned and older while a twin builds and with a reload error", () => {
      const twins = [store({ held: HELD, previous: PREVIOUS, loading: NEXT, reload_error: { snapshot: NEXT, detail: "the twin does not build" } })];
      expect(snapshotState(twins, HELD)).toBe("pinned");
      expect(snapshotState(twins, PREVIOUS)).toBe("older");
    }],
    ["is reload_error in Live mode for a snapshot that does not build and for a HEAD that cannot be read", () => {
      expect(snapshotState([store({ held: HELD, newest: NEXT, reload_error: { snapshot: NEXT, detail: "the twin does not build" } })], null)).toBe("reload_error");
      expect(snapshotState([store({ held: null, newest: null, reload_error: { snapshot: null, detail: "HEAD: no such file" } })], null)).toBe("reload_error");
    }],
    ["is empty for a store with no snapshot", () => {
      expect(snapshotState([store({ held: null, newest: null })], null)).toBe("empty");
      expect(snapshotState([store()], null)).toBe("empty");
    }],
    ["is null with no store and for a pinned twin that is not a run of the store", () => {
      expect(snapshotState([], null)).toBeNull();
      expect(snapshotState([{ id: "builtin.leaf-spine", href: "" }], null)).toBeNull();
      expect(snapshotState([store({ held: HELD }), { id: "builtin.leaf-spine", href: "" }], "builtin.leaf-spine")).toBeNull();
    }],
  ]));

  it("gives the cause of a reload error", () => {
    expect(reloadCause({ snapshot: NEXT })).toBe("build failed");
    expect(reloadCause({ snapshot: null })).toBe("HEAD not read");
  });

  it("prints the time of a snapshot as the UTC time of day", () => {
    expect(clockText(Date.UTC(2026, 10, 2, 8, 15, 9))).toBe("08:15:09 UTC");
    expect(clockText(Date.UTC(2026, 10, 2, 23, 59, 59))).toBe("23:59:59 UTC");
  });
});

describe("the change counts of a snapshot", () => {
  it("prints the changed and the removed devices", checkCases([
    ["prints the changed and the removed devices", () => {
      expect(changeText(3, 1)).toBe("3 devices changed, 1 removed");
      expect(changeText(0, 0)).toBe("0 devices changed, 0 removed");
      expect(changeText(1200, 14)).toBe("1200 devices changed, 14 removed");
    }],
    ["prints 1 device in the singular", () => {
      expect(changeText(1, 0)).toBe("1 device changed, 0 removed");
    }],
    ["prints only the counts that the server gives", () => {
      expect(changeText(null, 2)).toBe("2 removed");
      expect(changeText(4, null)).toBe("4 devices changed");
      expect(changeText(null, null)).toBeNull();
      expect(changeText(undefined, undefined)).toBeNull();
    }],
  ]));
});

describe("the wait between 2 reads of the twin list", () => {
  const idle = { hidden: false, loading: false, now: 1_000_000, collectAt: null };

  it("is 30 s on a visible page with no build", checkCases([
    ["is 30 s on a visible page with no build", () => {
      expect(POLL_IDLE_MS).toBe(30_000);
      expect(pollDelay(idle)).toBe(POLL_IDLE_MS);
    }],
    ["is 2 s while a twin builds", () => {
      expect(POLL_FAST_MS).toBe(2_000);
      expect(pollDelay({ ...idle, loading: true })).toBe(POLL_FAST_MS);
    }],
    ["is 2 s for 60 s after a local Collect now", () => {
      expect(COLLECT_WATCH_MS).toBe(60_000);
      expect(pollDelay({ ...idle, collectAt: idle.now })).toBe(POLL_FAST_MS);
      expect(pollDelay({ ...idle, collectAt: idle.now - 59_999 })).toBe(POLL_FAST_MS);
      expect(pollDelay({ ...idle, collectAt: idle.now - 60_000 })).toBe(POLL_IDLE_MS);
    }],
    ["is null on a hidden page", () => {
      expect(pollDelay({ ...idle, hidden: true })).toBeNull();
      expect(pollDelay({ ...idle, hidden: true, loading: true, collectAt: idle.now })).toBeNull();
    }],
  ]));
});

it("ignores an earlier snapshot response before the first result", async () => {
  const requests = new TraceRequests();
  const current = requests.start(PREVIOUS);
  const late = Promise.resolve("deliver").then((answer) => current() ? answer : null);
  expect(requests.switchTo(HELD)).toBe(true);
  expect(await late).toBeNull();
  const next = requests.start(HELD);
  expect(requests.switchTo(HELD)).toBe(false);
  expect(next()).toBe(true);
  expect(current()).toBe(false);
});

it("rejects a late store response on draft restoration but follows automatic Live updates", async () => {
  const requests = new TraceRequests();
  const restore = requests.selection();
  const current = requests.start("store");
  const pending = Promise.resolve("store answer").then((answer) => current() ? answer : null);
  expect(requests.switchTo(PREVIOUS, true)).toBe(false);
  expect(current()).toBe(true);
  expect(requests.switchTo(HELD, true)).toBe(false);
  expect(current()).toBe(true);
  expect(restore()).toBe(true);
  expect(requests.switchTo(HELD + "~d-0000000000000001~a")).toBe(true);
  expect(current()).toBe(false);
  expect(await pending).toBeNull();
  const draft = requests.start(HELD + "~d-0000000000000001~a");
  expect(requests.switchTo(HELD + "~d-0000000000000001~b")).toBe(true);
  expect(draft()).toBe(false);
});

it("an explicit pin ends the Live selection even when the displayed snapshot stays the same", () => {
  const requests = new TraceRequests();
  const restore = requests.selection();
  const store = requests.start("store");
  expect(requests.switchTo(HELD)).toBe(true);
  expect(store()).toBe(false);
  expect(restore()).toBe(false);
  const old = requests.start(HELD);
  requests.cancel();
  const pinned = requests.start(HELD);
  expect(old()).toBe(false);
  expect(pinned()).toBe(true);
});
