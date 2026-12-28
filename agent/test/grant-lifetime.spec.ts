import {env,runInDurableObject} from "cloudflare:test";
import {expect,it} from "vitest";
import {grants} from "../src/grants";

const day = 86400;
function exercise(test: (storage: DurableObjectStorage) => void) {
  return runInDurableObject(env.AGENT.getByName(crypto.randomUUID()), async (_,ctx) => {
    test(ctx.storage);
  });
}
function setup(storage: DurableObjectStorage) {
  const issue = {op:"issue", client:"test", host:"test.invalid", access:"a0", refresh:"r0", expiry:60, code:"code"} as const;
  expect(grants(storage,issue,0)).toBe(true);
  return {
    check: (time:number,n=0)=>grants(storage,{op:"check",access:"a"+n},time),
    list: (time:number)=>grants(storage,{op:"list"},time),
    rotate: (time:number,n=0)=>grants(storage,{op:"rotate",client:"test",previous:"r"+n,access:"a"+(n+1),refresh:"r"+(n+1)},time)
  };
}

it("slides on authenticated use only and refuses renewal at the idle deadline",()=>exercise(s=>{
  const g=setup(s);
  expect(g.check(899)).toBeTruthy();
  expect(g.check(900)).toBeNull();
  expect(g.rotate(day,99)).toBe(false);
  expect(g.list(30*day)).toMatchObject([{expires:30*day+899}]);
  expect(g.rotate(30*day+899)).toBe(false);
}));

it("caps both access and refresh at day 90 even after recent activity",()=>exercise(s=>{
  const g=setup(s);
  for(const [i,d] of [29,58,87].entries()) expect(g.rotate(d*day,i)).toBe(true);
  expect(g.rotate(90*day-10,3)).toBe(true);
  expect(g.check(90*day-1,4)).toBeTruthy();
  expect(g.list(90*day-1)).toMatchObject([{expires:90*day}]);
  expect(g.check(90*day,4)).toBeNull();
  expect(g.rotate(90*day,4)).toBe(false);
}));

it("recognizes refresh replay beyond the first idle window",()=>exercise(s=>{
  const g=setup(s);
  expect(g.rotate(29*day)).toBe(true);
  expect(g.rotate(31*day)).toBe(false);
  expect(g.rotate(31*day,1)).toBe(false);
}));

it("preserves the original deadline across upgrade and refresh",()=>exercise(s=>{
  const g=setup(s);
  s.sql.exec("DROP TABLE grant_caps_v1");
  expect(g.check(100)).toBeTruthy();
  expect(g.rotate(29*day)).toBe(true);
  expect(g.list(29*day)).toMatchObject([{expires:30*day}]);
  expect(g.rotate(30*day,1)).toBe(false);
}));
