// The installed browser always uses the same protected HTTP endpoints. Only
// fetch is replaced. Discovery, context binding and permission checks run normally.
import { afterEach, expect, vi } from "vitest";
import type { Call, Operation } from "../src/api/installed";
import { clearSession, identify } from "../src/api/session";

export const subject = "01".repeat(16);
const context = "f".repeat(32);
export const unavailable = "Request unavailable. Check the current state before resubmitting.";

export function json(body: unknown, status = 200, headers: Record<string, string> = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "cache-control": "no-store",
      "content-type": "application/json",
      "x-rsim-context": context,
      ...headers,
    },
  });
}

export function discovery(operations: Operation[], scopes: string[] = [], id = subject) {
  return [
    json({ session: true, subject: id, name: "ada", tiers: ["operator"], scopes, tables: null }),
    json({ session: true, operations }),
  ];
}

export const attempt = btoa("\x02".repeat(16)).replace(/=+$/, "");
export function challenge() {
  return json({
    subject: btoa("\x01".repeat(16)).replace(/=+$/, ""),
    attempt, challenge: btoa("\x03".repeat(32)).replace(/=+$/, ""), credentials: [], user_verification: false,
    approval: false, password_required: false,
  }, 202);
}

export function browser() {
  const request = vi.fn<typeof fetch>();
  vi.stubGlobal("fetch", request);
  const reply = (...responses: Response[]) => {
    for (const response of responses) request.mockResolvedValueOnce(response);
  };
  const posts = () => request.mock.calls.map(([url, init]) => {
    expect(init).toMatchObject({
      method: "POST", cache: "no-store", credentials: "same-origin", mode: "same-origin",
      redirect: "error", referrerPolicy: "no-referrer",
    });
    const headers = new Headers(init?.headers);
    expect(headers.get("content-type")).toBe("application/json");
    const body = JSON.parse(String(init?.body));
    if (url === "/v1/operations") {
      expect(headers.get("x-rsim-context")).toBe(body.operation === "getMe" ? null : context);
    } else {
      expect(url).toBe("/v1/auth/access");
      expect(headers.has("x-rsim-context")).toBe(false);
    }
    return { url, body };
  });
  const calls = (): Call[] => posts().map(({ url, body }) => {
    expect(url).toBe("/v1/operations");
    return body;
  });
  const authenticate = async (operations: Operation[], scopes: string[] = [], id = subject) => {
    reply(...discovery(operations, scopes, id));
    await identify();
    expect(calls()).toEqual([{ operation: "getMe" }, { operation: "capabilities" }]);
    request.mockClear();
  };
  return { request, reply, posts, calls, authenticate };
}

afterEach(() => {
  clearSession();
  vi.unstubAllGlobals();
});
