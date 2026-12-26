import { afterEach, expect, it, vi } from "vitest";
import { getConfigText, listConfigSections } from "../src/api/client";
import { identify, clearSession } from "../src/api/session";
import { access } from "../src/api/access";

vi.mock("../src/api/access",()=>({access:vi.fn(),signIn:vi.fn(),signOut:vi.fn(),setUp:vi.fn()}));

const subject = "a".repeat(32);
const snapshot = "snapshot-2026-12-26-030000";
const twin = {id:snapshot};
const section = {section:"config",file:"fixture/config@0123456789ab",format:"text",lines:1};
const config = {...section,device:"fixture",first_line:1,lines:[{number:1,text:"synthetic"}]};
const target = "e".repeat(64);

async function setup(returned: string) {
  const request = vi.fn();
  const me = {subject, session:true, tiers:["reader"], scopes:["rsim.twin.sources","rsim.twin.config"], tables:null};
  const grants = {session:true,operations:["getMe","capabilities","listConfigSections","prepareUnmask","getConfigText"]};
  for (const body of [me,grants,{twin,device:"fixture",sections:[section]},{target},{twin:{id:returned},config}]) {
    request.mockResolvedValueOnce(new Response(JSON.stringify(body),{headers:{
      "cache-control":"no-store", "content-type":"application/json","x-rsim-context":"f".repeat(32),
    }}));
  }
  vi.stubGlobal("fetch",request);
  await identify();
  const list = await listConfigSections("store","fixture");
  expect(list).toEqual({snapshot,sections:[section]});
  expect(access).not.toHaveBeenCalled();
  return {request, list};
}

afterEach(()=>{ clearSession(); vi.unstubAllGlobals(); vi.clearAllMocks(); });

it("binds the unmask request, verification and read to the exact selected page",async()=>{
  const {request,list} = await setup(snapshot);
  await expect(getConfigText("store","fixture","config",1)).rejects.toMatchObject({status:403});
  expect(request).toHaveBeenCalledTimes(3);
  await expect(getConfigText(list.snapshot,"fixture","config",1)).resolves.toEqual(config);
  const ops = request.mock.calls.slice(-2).map(([url,init])=>{
    expect(url).toBe("/v1/operations");
    return JSON.parse(init.body);
  });
  const args = {device:"fixture", section:"config", lines:"1-2000"};
  expect(ops).toEqual(["prepareUnmask","getConfigText"].map(operation=>({operation,snapshot,arguments:args})));
  expect(access).toHaveBeenCalledWith({operation:"unmask",target});
});

it("discards a response for a different snapshot",async()=>{
  const {list} = await setup("snapshot-2026-12-26-040000");
  await expect(getConfigText(list.snapshot,"fixture","config",1)).rejects.toMatchObject({status:403});
});
