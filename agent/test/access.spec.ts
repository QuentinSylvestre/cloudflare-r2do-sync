import { env,runInDurableObject } from "cloudflare:test";
import { it,expect } from "vitest";
import { grants } from "../src/grants";
import { decide, permitted, validFolder } from "../src/access";

it("keeps matching component-based and refuses nested sensitive roots",()=>{
  const roots=["private","restricted"];
  expect(validFolder("Lab/PRIVATE",roots)).toBe(true);
  expect(validFolder("Lab/Private/Restricted",roots)).toBe(false);
  expect(validFolder("Lab/Private/../Notes",roots)).toBe(false);
  expect(validFolder("Lab",roots)).toBe(false);
  expect(permitted("Lab/Private/x.md","Lab/Private",roots)).toBe(true);
  for(const path of ["Lab/Private2/x","Lab/private/x","Lab/Private/.trash/x","Lab/Private/Restricted/x"])
    expect(permitted(path,"Lab/Private",roots)).toBe(false);
});
it("expires pending links after ten minutes and active access after thirty including refresh",async()=>{
  await runInDurableObject(env.AGENT.getByName(crypto.randomUUID()),(_instance,ctx)=>{
    const s=ctx.storage;
    grants(s,{op:"issue",client:"a",access:"first",refresh:"r",host:"test",code:"code",expiry:100},0);
    const id=grants(s,{op:"check",access:"first"},1);
    if(typeof id!=="string")throw Error("no grant");
    const request={op:"request",id,mode:"read",ticket:"first-link",folder:"Private"} as const;
    decide(s,request,2);
    expect(decide(s,{op:"approve",ticket:request.ticket},602)).toBeNull();
    decide(s,{...request,ticket:"second-link"},603);
    const approval={op:"approve",ticket:"second-link"} as const;
    expect(decide(s,approval,604)).toMatchObject({active:1,expires:2404});
    expect(decide(s,approval,605)).toBeNull();
    const current={op:"current",id,access:"first"} as const;
    expect(decide(s,current,900)).toBeNull();
    grants(s,{op:"rotate",previous:"r",refresh:"r2",client:"a",access:"second"},1520);
    expect(decide(s,{...current,access:"second"},2403)).toMatchObject({mode:"read"});
    expect(decide(s,{...current,access:"second"},2404)).toBeNull();
  });
});
