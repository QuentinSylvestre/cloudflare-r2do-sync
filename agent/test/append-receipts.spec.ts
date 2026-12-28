import {env,runInDurableObject} from "cloudflare:test";
import {expect,it} from "vitest";
import {appendOnce} from "../src/append-receipts";

const args = {operation_id: crypto.randomUUID(), path:"Test.md", text:"private example"};
function receipt(storage: DurableObjectStorage, apply: () => Promise<string>, request = args) {
  return appendOnce(storage,"test-url","synthetic-key",request,apply);
}

it("records a completed append and rejects changes under the same ID",async()=>{
  const stub=env.AGENT.getByName(crypto.randomUUID());
  let count=0;
  const save=async()=>{ count++; return "saved"; };
  await runInDurableObject(stub,async(_,ctx)=>{
    expect(await receipt(ctx.storage,save)).toBe("saved");
  });
  await runInDurableObject(stub,async(_,ctx)=>{
    expect(await receipt(ctx.storage,save)).toContain("already committed");
    for(const change of [{path:"Other.md"},{text:"other"}]){
      await expect(receipt(ctx.storage,save,{...args,...change})).rejects.toThrow(/different append/);
    }
    const rows=JSON.stringify(ctx.storage.sql.exec("SELECT * FROM append_v1").toArray());
    for(const value of Object.values(args)) expect(rows).not.toContain(value);
    expect(count).toBe(1);
    await receipt(ctx.storage,save,{...args,operation_id:crypto.randomUUID()});
    expect(count).toBe(2);
  });
});

it("does not resubmit after an ambiguous interruption",async()=>{
  await runInDurableObject(env.AGENT.getByName(crypto.randomUUID()),async(_,ctx)=>{
    let attempts=0;
    const lost=async()=>{attempts++;throw Error("response lost");};
    await expect(receipt(ctx.storage,lost)).rejects.toThrow(/response lost/);
    await expect(receipt(ctx.storage,lost)).rejects.toThrow(/unconfirmed/);
    expect(attempts).toBe(1);
  });
});

it("reserves the ID before simultaneous submissions and rejects malformed IDs",async()=>{
  await runInDurableObject(env.AGENT.getByName(crypto.randomUUID()),async(_,ctx)=>{
    let count=0;
    const save=async()=>{count++;return "saved";};
    for(const id of ["","short"," ".repeat(32),"a".repeat(129)]) {
      await expect(receipt(ctx.storage,save,{...args,operation_id:id})).rejects.toThrow(/operation_id/);
    }
    const results=await Promise.allSettled([receipt(ctx.storage,save),receipt(ctx.storage,save)]);
    expect(count).toBe(1);
    expect(results.some(r=>r.status==="fulfilled" && r.value==="saved")).toBe(true);
  });
});
