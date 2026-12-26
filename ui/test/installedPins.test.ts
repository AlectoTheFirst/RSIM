import { afterEach, expect, it, vi } from "vitest";
import { getInventory, getSshPins, replacePin } from "../src/api/client";
import { identify, clearSession } from "../src/api/session";
import { access } from "../src/api/access";

vi.mock("../src/api/access",()=>({access:vi.fn(),signIn:vi.fn(),signOut:vi.fn(),setUp:vi.fn()}));

const subject = "a".repeat(32);
const pin = {device:"b".repeat(32), name:"router 2", endpoint:"c".repeat(64), fingerprint:"d".repeat(64), revision:7};
const staged = {
  name:pin.name, device:pin.device, inventory_version:24, previous:pin.fingerprint, previous_policy:"1".repeat(64),
  policy:"2".repeat(64), history:"3".repeat(64), endpoint:pin.endpoint, fingerprint:"4".repeat(64),
  approver:"5".repeat(32), staged:"6".repeat(64), target:"7".repeat(64),
};
const record = {queued:true,job:"8".repeat(32),request:"9".repeat(64)};
const proof = {target:"e".repeat(64)};

async function signedIn() {
  const request = vi.fn();
  const me = {subject, session:true, tiers:["admin"], scopes:["rsim.inventory.pins"], tables:null};
  const grants = {session:true,operations:["getInventory","listSshPins","prepareApproval","replacePin"]};
  for (const body of [me,grants,{version:24},{pins:[pin,{device:"1".repeat(32)}],next_offset:null},proof,record]) {
    request.mockResolvedValueOnce(new Response(JSON.stringify(body),{headers:{
      "cache-control":"no-store", "content-type":"application/json","x-rsim-context":"f".repeat(32),
    }}));
  }
  vi.stubGlobal("fetch",request);
  await identify();
  await getInventory();
  const pins = await getSshPins();
  expect(pins).toHaveLength(1);
  return {request, current:pins[0]!};
}

afterEach(()=>{ clearSession(); vi.unstubAllGlobals(); vi.clearAllMocks(); });

it("binds the signed request and second administrator's receipt to the exact staged device",async()=>{
  const {request,current} = await signedIn();
  const receipt = await replacePin(pin.name,current,JSON.stringify(staged));
  expect(receipt).toEqual({operation:"confirm_pin",job:record.job,target:staged.target,request:record.request});
  const operations = request.mock.calls.slice(-2).map(([url,init])=>{
    expect(url).toBe("/v1/operations");
    return JSON.parse(init.body);
  });
  const call = operations[1];
  expect(operations[0]).toEqual({operation:"prepareApproval",arguments:{request:call}});
  expect(access).toHaveBeenCalledWith({operation:"approve",target:proof.target});
  expect(call.operation).toBe("replacePin");
  const {inventory_version, ...expected} = staged;
  expect(call.arguments).toEqual({...expected,version:inventory_version,idempotency_key:expect.stringMatching(/^[0-9a-f]{32}$/)});
});

it("refuses a name alone, a stale pin, self approval, a different endpoint and a changed version before any approval",async()=>{
  const {request,current} = await signedIn();
  await expect(replacePin(pin.name)).rejects.toMatchObject({status:403});
  for (const changed of [{previous:staged.policy},{approver:subject},{endpoint:staged.policy},
      {inventory_version:23},{device:subject},{fingerprint:staged.previous},{name:"router 3"},{unexpected:true}]) {
    await expect(replacePin(pin.name,current,JSON.stringify({...staged,...changed}))).rejects.toMatchObject({status:400});
  }
  expect(access).not.toHaveBeenCalled();
  expect(request).toHaveBeenCalledTimes(4);
});
