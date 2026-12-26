import { afterEach, describe, expect, it, vi } from "vitest";
import { clearSession, enterPage, identify, invoke, keep, recall, exchange } from "../src/api/session";
import { operation, send } from "../src/api/request";
import { selectors } from "../src/api/installed";

const user = (subject:string) => ({ subject,session:true,name:"fixture",tiers:["operator"],scopes:["rsim.twin.query"],tables:null });
const grants = { session:true,operations:["getMe","capabilities","createQuery","getQuery","queryTable"] };
function answer(value:unknown, stamp:string, status=200) {
  return new Response(JSON.stringify(value),{status,headers:{
    "cache-control":"no-store","content-type":"application/json","x-rsim-context":stamp
  }});
}
const a = "a".repeat(32);
const b = "b".repeat(32);
afterEach(()=>{clearSession();vi.unstubAllGlobals();});

describe("installed protected client",()=>{
  it("drops pending and already downloaded replies when a second user signs in",async()=>{
    let finish!:(r:Response)=>void;
    const pending = new Promise<Response>(resolve=>{finish=resolve;});
    const fetch = vi.fn()
      .mockResolvedValueOnce(answer(user(a),a)).mockResolvedValueOnce(answer(grants,a))
      .mockResolvedValueOnce(answer({value:"first"},a)).mockReturnValueOnce(pending)
      .mockResolvedValueOnce(answer(user(b),b)).mockResolvedValueOnce(answer(grants,b));
    vi.stubGlobal("fetch",fetch);
    await identify();
    keep("draft","private");
    const downloaded = await invoke({operation:"getQuery",arguments:{reference:a}});
    const late = invoke({operation:"getQuery",arguments:{reference:b}});
    clearSession();
    await identify();
    finish(answer({value:"old"},a));
    await expect(late).rejects.toMatchObject({name:"AbortError"});
    await expect(downloaded.json()).rejects.toMatchObject({name:"AbortError"});
    expect(recall("draft")).toBeUndefined();
    expect(fetch.mock.calls[3]![1].signal.aborted).toBe(true);
  });
  it("rejects disabled sign-in, missing identity, changed authorization and cached results",async()=>{
    for (const bad of [answer({sign_in:false},a),answer({},a,404),new Response("{}")]){
      vi.stubGlobal("fetch",vi.fn().mockResolvedValueOnce(bad));
      await expect(identify()).rejects.toBeDefined();
      await expect(invoke({operation:"getQuery",arguments:{}})).rejects.toBeDefined();
      clearSession();
    }
    vi.stubGlobal("fetch",vi.fn().mockResolvedValueOnce(answer(user(a),a)).mockResolvedValueOnce(answer(grants,a)).mockResolvedValueOnce(answer({},b)));
    await identify();
    keep("draft","private");
    await expect(invoke({operation:"getQuery",arguments:{}})).rejects.toBeDefined();
    expect(recall("draft")).toBeUndefined();
  });
  it("sends selectors, overlays and search values only in authorized bodies",async()=>{
    const fetch=vi.fn().mockResolvedValueOnce(answer(user(a),a)).mockResolvedValueOnce(answer(grants,a))
      .mockResolvedValueOnce(answer({rows:[]},a)).mockResolvedValueOnce(answer({},a,503));
    vi.stubGlobal("fetch",fetch);
    await identify();
    await send("/v1/twins/snapshot-example/tables/devices/rows?device=private&limit=2&down=host%3A1");
    const [url,init]=fetch.mock.calls[2]!;
    expect(url).toBe("/v1/operations");
    expect(init).toMatchObject({method:"POST",cache:"no-store",redirect:"error",credentials:"same-origin",referrerPolicy:"no-referrer"});
    expect(init.headers["X-Rsim-Context"]).toBe(a);
    expect(JSON.parse(init.body)).toEqual({operation:"queryTable",snapshot:"snapshot-example",arguments:{table:"devices",limit:2,down:["host:1"],filters:{device:["private"]}}});
    await expect(exchange("/v1/auth/access",{intent:{operation:"register"}})).rejects.toMatchObject({status:503});
    expect(fetch).toHaveBeenCalledTimes(4);
  });
  it("rejects old or unmapped selectors and erases incoming history before mounting",()=>{
    expect(selectors.length).toBeGreaterThan(100);
    expect(()=>operation("/v1/twins/store/queries/h"+a)).toThrow();
    expect(()=>operation("/v1/twins/%2e%2e/tables")).toThrow();
    expect(()=>operation("/v1/unknown?name=private")).toThrow();
    const replaceState=vi.fn();
    vi.stubGlobal("window",{location:{hash:"#old=query",search:"?password=private"},history:{replaceState}});
    expect(enterPage()).toBe("");
    expect(replaceState).toHaveBeenCalledWith(null,"","/");
    window.location.hash="#q="+a;
    expect(enterPage()).toBe("?q="+a);
  });
});
