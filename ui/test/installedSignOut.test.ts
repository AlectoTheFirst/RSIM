import { afterEach, expect, it, vi } from "vitest";
import { endBrowserSession } from "../src/auth/endBrowserSession";
import { clearSession, currentSubject, identify, keep, recall, stamp } from "../src/api/session";

const headers = { "cache-control":"no-store", "content-type":"application/json", "x-rsim-context":"a".repeat(32) };
const reader = (subject:string) => new Response(JSON.stringify({
  subject, session:true, tiers:["reader"], scopes:[], tables:null
}), {headers});
const grants = () => new Response(JSON.stringify({session:true, operations:["getMe","capabilities"]}), {headers});
const confirmed = () => new Response(null, {status:204,headers});

afterEach(()=>{
  clearSession();
  vi.unstubAllGlobals();
});

it("clears local state even when sign-out fails and waits for an explicit retry", async()=>{
  const send = vi.fn().mockResolvedValueOnce(reader("1".repeat(32))).mockResolvedValueOnce(grants())
    .mockResolvedValueOnce(new Response(null,{status:503})).mockResolvedValueOnce(confirmed());
  vi.stubGlobal("fetch",send);
  await identify();
  keep("draft","private");
  const pending = endBrowserSession();
  expect(currentSubject()).toBeNull();
  expect(recall("draft")).toBeUndefined();
  expect(await pending).toBe("unconfirmed");
  expect(send).toHaveBeenCalledTimes(3);
  expect(await endBrowserSession()).toBe("confirmed");
  expect(send.mock.calls.slice(2).map(([url])=>url)).toEqual(["/v1/auth/logout","/v1/auth/logout"]);
});

it("ignores an old sign-out result once a different tab has changed the session", async()=>{
  let complete!:(r:Response)=>void;
  const late = new Promise<Response>(resolve=>{ complete=resolve; });
  const send = vi.fn().mockReturnValueOnce(late)
    .mockResolvedValueOnce(reader("2".repeat(32))).mockResolvedValueOnce(grants());
  vi.stubGlobal("fetch",send);
  const old = endBrowserSession();
  clearSession();
  await identify();
  const current = stamp();
  complete(confirmed());
  expect(await old).toBe("superseded");
  expect(stamp()).toBe(current);
  expect(currentSubject()).toBe("2".repeat(32));
  expect(send).toHaveBeenCalledTimes(3);
});
