import {env} from "cloudflare:test";
import {it,expect} from "vitest";
import worker from "../src/index";
import {randomToken} from "../src/grants";

const origin="https://agent.test";
const callback="https://chatgpt.com/connector_platform_oauth_redirect";
type Pair={access_token:string;refresh_token:string;expires_in:number};
const keys={...env,MCP_REQUIRE_GRANTS:"1",MCP_OWNER_TOKEN:randomToken()+"!%+&="};
const fetchAgent=(path:string,init:RequestInit)=>worker.fetch(new Request(origin+path,init),keys);
const form=(path:string,data:Record<string,string>)=>fetchAgent(path,{method:"POST",body:new URLSearchParams(data)});
const admin=(t:string,id?:string)=>fetchAgent("/admin/grants"+(id?"?id="+id:""),{method:id?"DELETE":"GET",headers:{authorization:"Bearer "+t}});
const list=async()=> (await admin(keys.MCP_OWNER_TOKEN)).json<{id:string}[]>();
const ping=async(t:string)=>(await fetchAgent("/mcp",{method:"POST",headers:{authorization:"Bearer "+t,"content-type":"application/json"},body:JSON.stringify({jsonrpc:"2.0",id:1,method:"ping"})})).status;
async function connect(){
  const r=await fetchAgent("/oauth/register",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({redirect_uris:[callback]})});
  const {client_id}=await r.json<{client_id:string}>();
  const code_verifier=randomToken();
  const bytes=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(code_verifier));
  const code_challenge=btoa(String.fromCharCode(...new Uint8Array(bytes))).replaceAll("+","-").replaceAll("/","_").replace(/=+$/,"");
  const data={client_id,code_challenge,code_challenge_method:"S256",response_type:"code",redirect_uri:callback,token:keys.MCP_OWNER_TOKEN};
  expect((await form("/oauth/authorize",{...data,redirect_uri:callback+"2"})).status).toBe(400);
  const consent=await form("/oauth/authorize",data);
  expect(consent.status).toBe(302);
  const code=new URL(consent.headers.get("location")!).searchParams.get("code")!;
  const exchange=(id=client_id)=>form("/oauth/token",{grant_type:"authorization_code",code,code_verifier,client_id:id,redirect_uri:callback});
  expect((await exchange("other")).status).toBe(400);
  const first=await exchange();
  expect(first.status).toBe(200);
  const tokens=await first.json<Pair>();
  expect((await exchange()).status).toBe(400);
  expect(tokens.expires_in).toBe(900);
  expect(new Set([tokens.access_token,tokens.refresh_token,keys.MCP_OWNER_TOKEN,keys.MCP_BEARER]).size).toBe(4);
  const rotate=(id=client_id)=>form("/oauth/token",{grant_type:"refresh_token",client_id:id,refresh_token:tokens.refresh_token});
  return {...tokens,rotate};
}
it("isolates clients, rotates credentials and revokes the replayed family",async()=>{
  const a=await connect(), b=await connect();
  for(const t of [keys.MCP_BEARER,keys.MCP_OWNER_TOKEN,a.refresh_token]) expect(await ping(t)).toBe(401);
  expect(await ping(a.access_token)).toBe(200);
  expect((await admin(a.access_token)).status).toBe(401);
  expect((await a.rotate("other")).status).toBe(400);
  const rotated=await (await a.rotate()).json<Pair>();
  expect(rotated.refresh_token).not.toBe(a.refresh_token);
  expect(await ping(a.access_token)).toBe(401);
  expect(await ping(rotated.access_token)).toBe(200);
  expect((await a.rotate()).status).toBe(400);
  expect(await ping(rotated.access_token)).toBe(401);
  expect(await ping(b.access_token)).toBe(200);
  const active=await list();
  expect(active).toHaveLength(1);
  await admin(keys.MCP_OWNER_TOKEN,active[0].id);
  expect(await ping(b.access_token)).toBe(401);
  expect((await b.rotate()).status).toBe(400);
});

it("fails closed when the owner secret is missing, malformed or reused",async()=>{
  for(const value of [undefined,"","short",randomToken()+" ",randomToken()+"\n",keys.MCP_BEARER]){
    const res=await worker.fetch(new Request(origin+"/mcp",{headers:{authorization:"Bearer "+keys.MCP_BEARER}}),{...keys,MCP_OWNER_TOKEN:value});
    expect(res.status).toBe(401);
  }
});
it("prevents two parallel refreshes from keeping a credential alive",async()=>{
  const client=await connect();
  const responses=await Promise.all([client.rotate(),client.rotate()]);
  expect(responses.map(r=>r.status).sort()).toEqual([200,400]);
  const tokens=await responses.find(r=>r.status===200)!.json<Pair>();
  expect(await ping(tokens.access_token)).toBe(401);
});
it("an owner rotation disconnects previously authorized clients",async()=>{
  const a=await connect();
  expect(await ping(a.access_token)).toBe(200);
  const res=await worker.fetch(new Request(origin+"/mcp",{headers:{authorization:"Bearer "+a.access_token}}),{...keys,MCP_OWNER_TOKEN:randomToken()});
  expect(res.status).toBe(401);
});
