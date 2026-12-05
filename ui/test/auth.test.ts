// The sign-in, access scopes and API tokens as data.
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { ApiProblem, getMe, getSourceLines, getTwin, listTwins, onNewestRun, onReplaced, onUnauthorized, retryAfterSeconds, revokeToken, signIn } from "../src/api/client";
import type { Me, TokenInfo } from "../src/api/types";
import { navFor } from "../src/page/frame";
import { viewOf, viewSearch } from "../src/page/url";
import {
  allowsTable,
  chosenScopes,
  daysValue,
  hasScope,
  initials,
  problemText,
  secondsLeft,
  selectableTokenScopes,
  ssoErrorText,
  timeText,
  tokenState,
  waitDetail,
  waitUntil,
} from "../src/auth/model";

const token = (t: Partial<TokenInfo>): TokenInfo => ({
  id: 1,
  name: "ci",
  scopes: ["rsim.twin.query"],
  created_at: "2026-11-01T10:00:00Z",
  revoked: false,
  ...t,
});

const me = (m: Partial<Me>): Me => ({
  name: "ada",
  auth_source: "local",
  via: "session",
  tiers: ["read-all"],
  scopes: ["rsim.twin.query", "rsim.twin.topology", "rsim.twin.tables"],
  tables: null,
  sso_token_max_days: null,
  ...m,
});

describe("problems", () => {
  it("shows the detail of a problem", () => {
    expect(problemText(new ApiProblem(401, "sign_in_failed", "the user name or the password is wrong"))).toBe(
      "the user name or the password is wrong",
    );
    expect(problemText(new Error("network"))).toBe("network");
  });

  it("reads the seconds of Retry-After", () => {
    expect(retryAfterSeconds("30")).toBe(30);
    expect(retryAfterSeconds(null)).toBeNull();
    expect(retryAfterSeconds("Wed, 21 Oct 2026 07:28:00 GMT")).toBeNull();
  });

  it("counts down the wait of a 429", () => {
    const p = new ApiProblem(429, "too_many_sign_ins", "too many failed sign-ins, wait 30 s", "", 30);
    const until = waitUntil(p, 1000)!;
    expect(until).toBe(31000);
    expect(secondsLeft(until, 12500)).toBe(19);
    expect(secondsLeft(until, 40000)).toBe(0);
    expect(waitDetail(p.detail, 19)).toBe("too many failed sign-ins, wait 19 s");
    expect(waitDetail("too many requests", 4)).toBe("too many requests, wait 4 s");
    expect(waitUntil(new ApiProblem(401, "", "x"), 0)).toBeNull();
  });

  it("maps SSO error codes to readable text", () => {
    expect(ssoErrorText(null)).toBeNull();
    expect(ssoErrorText("group_not_allowed")).toBe("Your account is not a member of an allowed group.");
    expect(ssoErrorText("account_disabled")).toBe("This account is disabled.");
    expect(ssoErrorText("custom_error")).toBe("custom error");
  });
});

describe("capabilities and navigation", () => {
  it("checks atomic scopes and per-table allowlists", () => {
    expect(hasScope(null, "rsim.admin")).toBe(true);
    expect(allowsTable(null, "fib")).toBe(true);

    const limited = me({ scopes: ["rsim.twin.query", "rsim.twin.tables"], tables: ["devices", "interfaces"] });
    expect(hasScope(limited, "rsim.twin.query")).toBe(true);
    expect(hasScope(limited, "rsim.whatif.read")).toBe(false);
    expect(allowsTable(limited, "devices")).toBe(true);
    expect(allowsTable(limited, "fib")).toBe(false);

    const noTables = me({ scopes: ["rsim.twin.query"], tables: null });
    expect(allowsTable(noTables, "devices")).toBe(false);
  });

  it("excludes session-only rsim.tokens.own from selectable token scopes", () => {
    const u = me({ scopes: ["rsim.tokens.own", "rsim.admin", "rsim.twin.query", "rsim.mcp"] });
    expect(selectableTokenScopes(u)).toEqual(["rsim.twin.query", "rsim.mcp", "rsim.admin"]);
  });

  it("builds navigation tabs from permitted views", () => {
    expect(navFor(null)).toEqual(["Trace", "Topology", "What-If", "Tables", "Coverage", "Inventory"]);
    expect(navFor(me({ scopes: ["rsim.twin.query", "rsim.twin.topology"] }))).toEqual(["Trace", "Topology"]);
    expect(navFor(me({ scopes: ["rsim.twin.query", "rsim.admin"] }))).toEqual(["Trace", "Settings"]);
    expect(navFor(me({ scopes: ["rsim.mcp"] }))).toEqual([]);
  });
});

describe("tokens", () => {
  const now = "2026-11-19T12:00:00Z";
  it("gives the state of a token", () => {
    expect(tokenState(token({}), now)).toBe("active");
    expect(tokenState(token({ revoked: true }), now)).toBe("revoked");
    expect(tokenState(token({ expires_at: "2026-11-18T12:00:00Z" }), now)).toBe("expired");
    expect(tokenState(token({ expires_at: "2026-12-18T12:00:00Z" }), now)).toBe("active");
  });

  it("reads the days of a new token and enforces maxDays", () => {
    expect(daysValue("")).toBeNull();
    expect(daysValue(" 30 ")).toBe(30);
    expect(daysValue("0")).toBe("invalid");
    expect(daysValue("1.5")).toBe("invalid");
    expect(daysValue("90", 90)).toBe(90);
    expect(daysValue("91", 90)).toBe("invalid");
  });

  it("keeps the scopes in the order of the user", () => {
    expect(chosenScopes(["rsim.twin.query", "rsim.inventory.write", "rsim.admin"], new Set(["rsim.admin", "rsim.twin.query"]))).toEqual([
      "rsim.twin.query",
      "rsim.admin",
    ]);
  });

  it("writes a time and the initials", () => {
    expect(timeText("2026-11-01T10:00:00Z", "never")).toBe("2026-11-01 10:00");
    expect(timeText(null, "never")).toBe("never");
    expect(initials("ada.lovelace")).toBe("AL");
    expect(initials("admin")).toBe("AD");
  });
});

describe("the views Tokens and Settings in the URL", () => {
  it("reads and writes the views", () => {
    expect(viewOf("?view=tokens")).toBe("Tokens");
    expect(viewSearch("Tokens", "t1")).toBe("?view=tokens&twin=t1");
    expect(viewOf("?view=settings")).toBe("Settings");
    expect(viewSearch("Settings", "t1")).toBe("?view=settings&twin=t1");
  });
});

describe("the requests", () => {
  const real = globalThis.fetch;
  let calls = 0;
  const answer = (status: number, body: unknown, headers: Record<string, string> = {}) => {
    globalThis.fetch = (async () =>
      new Response(body === null ? null : JSON.stringify(body), {
        status,
        headers: { "content-type": "application/json", ...headers },
      })) as typeof fetch;
  };
  beforeEach(() => {
    calls = 0;
    onUnauthorized(() => {
      calls += 1;
    });
  });
  afterEach(() => {
    globalThis.fetch = real;
    onUnauthorized(null);
  });

  it("calls the handler on a 401 of a view request", async () => {
    answer(401, { code: "unauthorized", detail: "sign in, or give an API token" });
    await expect(listTwins()).rejects.toBeInstanceOf(ApiProblem);
    expect(calls).toBe(1);
  });

  it("takes a 401 of the sign-in and of the user as an answer", async () => {
    answer(401, { code: "sign_in_failed", detail: "the user name or the password is wrong" });
    await expect(signIn("ada", "x")).rejects.toMatchObject({ status: 401, code: "sign_in_failed" });
    await expect(getMe()).rejects.toMatchObject({ status: 401 });
    expect(calls).toBe(0);
  });

  it("reads the wait of a 429", async () => {
    answer(429, { code: "too_many_sign_ins", detail: "too many failed sign-ins, wait 30 s" }, { "retry-after": "30" });
    await expect(signIn("ada", "x")).rejects.toMatchObject({ status: 429, retryAfter: 30 });
  });

  it("sends a request of a replaced run again on the newest run", async () => {
    let replaced = 0;
    onReplaced(() => {
      replaced += 1;
    });
    const paths: string[] = [];
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      const path = String(input);
      paths.push(path);
      return path.startsWith("/v1/twins/snapshot-2026-11-22-140503")
        ? new Response(JSON.stringify({ code: "snapshot_replaced", detail: "snapshot-2026-11-22-140503 is replaced by snapshot-2026-11-22-140505" }), {
            status: 410,
            headers: { "content-type": "application/problem+json" },
          })
        : new Response(JSON.stringify({ twin: { id: "snapshot-2026-11-22-140505" } }), { status: 200, headers: { "content-type": "application/json" } });
    }) as typeof fetch;
    try {
      await expect(getTwin("snapshot-2026-11-22-140503")).resolves.toMatchObject({ twin: { id: "snapshot-2026-11-22-140505" } });
      await expect(getSourceLines("snapshot-2026-11-22-140503", { file: "r1/config@ab", first_line: 1, last_line: 2 })).rejects.toMatchObject({
        status: 410,
        code: "snapshot_replaced",
      });
    } finally {
      onReplaced(null);
    }
    expect(paths[0]).toBe("/v1/twins/snapshot-2026-11-22-140503");
    expect(paths[1]).toBe("/v1/twins/store");
    expect(paths.slice(2).every((p) => p.startsWith("/v1/twins/snapshot-2026-11-22-140503/sources"))).toBe(true);
    expect(replaced).toBe(2);
    expect(calls).toBe(0);
  });

  it("keeps a trace step and source lines on their run", () => {
    expect(onNewestRun("/v1/twins/snapshot-2026-11-22-140503/tables/devices/rows?limit=5")).toBe("/v1/twins/store/tables/devices/rows?limit=5");
    expect(onNewestRun("/v1/twins/snapshot-2026-11-22-140503/queries")).toBe("/v1/twins/store/queries");
    expect(onNewestRun("/v1/twins/snapshot-2026-11-22-140503")).toBe("/v1/twins/store");
    expect(onNewestRun("/v1/twins/snapshot-2026-11-22-140503/queries/q1/steps/0/7")).toBeNull();
    expect(onNewestRun("/v1/twins/snapshot-2026-11-22-140503/sources?file=x&lines=1-2")).toBeNull();
    expect(
      onNewestRun("/v1/twins/snapshot-2026-11-22-140503/blast-radius?against=snapshot-2026-11-22-140503&down=core1%3Aeth0"),
    ).toBe("/v1/twins/store/blast-radius?against=store&down=core1%3Aeth0");
    expect(
      onNewestRun("/v1/twins/snapshot-2026-11-22-140503/impact?against=snapshot-2026-11-22-140000", "snapshot-2026-11-22-140503"),
    ).toBe("/v1/twins/store/impact?against=snapshot-2026-11-22-140000");
    expect(
      onNewestRun("/v1/twins/snapshot-2026-11-22-140503/queries/diff?against=snapshot-2026-11-22-140000&down=core1%3Aeth0", "snapshot-2026-11-22-140000"),
    ).toBe("/v1/twins/snapshot-2026-11-22-140503/queries/diff?against=store&down=core1%3Aeth0");
    expect(
      onNewestRun("/v1/twins/store/queries/diff?against=snapshot-2026-11-22-140000&down=core1%3Aeth0"),
    ).toBe("/v1/twins/store/queries/diff?against=store&down=core1%3Aeth0");
    expect(onNewestRun("/v1/twins/builtin.ecmp/tables")).toBeNull();
  });

  it("takes a 204 of a revoke", async () => {
    answer(204, null);
    await expect(revokeToken(3)).resolves.toBeUndefined();
  });
});
