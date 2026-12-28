// Only digests cross the storage boundary. One object per issuer and owner key.
import type { AgentEnv } from "./env";
export const TTL = 900;
const lifetime = 30 * 86400;
const hex = (b: Uint8Array) => Array.from(b,x=>x.toString(16).padStart(2,"0")).join("");
export const randomToken = () => hex(crypto.getRandomValues(new Uint8Array(32)));
export async function digest(s: string) {
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(s))));
}
export function owner(env: AgentEnv) {
  const key = env.MCP_OWNER_TOKEN;
  return key === undefined ? (env.MCP_REQUIRE_GRANTS === undefined ? env.MCP_BEARER : "") :
    (/^[a-zA-Z0-9]{40,128}$/.test(key) && key !== env.MCP_BEARER ? key : "");
}
export async function registry(env: AgentEnv, origin: string) {
  return env.AGENT.getByName("oauth:"+await digest(JSON.stringify([origin,owner(env)])));
}
export type Action =
  | { op:"issue"; code:string; expiry:number; client:string; host:string; access:string; refresh:string }
  | { op:"rotate"; previous:string; client:string; access:string; refresh:string }
  | { op:"check"; access:string }
  | { op:"list" }
  | { op:"revoke"; id:string };
export function grants(storage: DurableObjectStorage, a: Action, now: number) {
  const sql=storage.sql;
  return storage.transactionSync(()=>{
    sql.exec("CREATE TABLE IF NOT EXISTS grants_v1(id TEXT PRIMARY KEY,client TEXT,host TEXT,access TEXT UNIQUE,until_at INTEGER,refresh TEXT UNIQUE,expires INTEGER)");
    sql.exec("CREATE TABLE IF NOT EXISTS used_v1(hash TEXT PRIMARY KEY,id TEXT,expires INTEGER)");
    if(a.op==="check") return sql.exec<{id:string}>("SELECT id FROM grants_v1 WHERE access=? AND until_at>? AND expires>?",a.access,now,now).toArray()[0]?.id ?? null;
    sql.exec("DELETE FROM grants_v1 WHERE expires<=?",now);
    sql.exec("DELETE FROM used_v1 WHERE expires<=?",now);
    if(a.op==="list") return sql.exec("SELECT id,host,expires FROM grants_v1 ORDER BY expires DESC").toArray();
    if(a.op==="revoke") return sql.exec("DELETE FROM grants_v1 WHERE id=?",a.id).rowsWritten===1;
    if(a.op==="issue"){
      if(a.expiry<=now || sql.exec("SELECT 1 FROM used_v1 WHERE hash=?",a.code).toArray().length) return false;
      const id=crypto.randomUUID();
      sql.exec("INSERT INTO used_v1 VALUES(?,?,?)",a.code,id,a.expiry);
      sql.exec("INSERT INTO grants_v1 VALUES(?,?,?,?,?,?,?)",id,a.client,a.host,a.access,now+TTL,a.refresh,now+lifetime);
      return true;
    }
    const row=sql.exec<{id:string;expires:number}>("SELECT id,expires FROM grants_v1 WHERE refresh=? AND client=?",a.previous,a.client).toArray()[0];
    if(!row){
      // A reused refresh token revokes only the corresponding grant.
      sql.exec("DELETE FROM grants_v1 WHERE client=? AND id IN (SELECT id FROM used_v1 WHERE hash=?)",a.client,a.previous);
      return false;
    }
    sql.exec("INSERT INTO used_v1 VALUES(?,?,?)",a.previous,row.id,row.expires);
    sql.exec("UPDATE grants_v1 SET access=?,until_at=?,refresh=? WHERE id=?",a.access,now+TTL,a.refresh,row.id);
    return true;
  });
}
