import { owner, registry, randomToken, digest } from "./grants";
import type { AgentEnv } from "./env";
import { tokensMatch } from "./bearer";
import { readBounded } from "./mcp";
import { pathError } from "../../plugin/src/paths";

// Set by the private build. An unconfigured build has no approval route.
export const sensitiveRoots: readonly string[] = [];
export type Mode = "read" | "write";
export type Session = {origin:string; id:string; access:string};
export type Permit = {folder:string; mode:Mode; ticket:string; expires:number};
export type Decision = {op:"request"; id:string; folder:string; mode:Mode; ticket:string}
  | {op:"inspect"|"approve"|"revoke"; ticket:string}
  | {op:"current"; id:string; access:string};

export function privatePath(path:string, roots=sensitiveRoots) {
  return path.normalize("NFC").toLowerCase().split("/").some(p=>roots.includes(p));
}
export function permitted(path:string,folder:string,roots=sensitiveRoots){
  const p=path.normalize("NFC");
  return p.startsWith(folder+"/") && !privatePath(p.slice(folder.length+1),roots) &&
    !p.split("/").some(x=>x.startsWith("."));
}
export function validFolder(folder:string,roots=sensitiveRoots){
  return folder.length>0 && folder.length<=240 && !pathError(folder) &&
    folder===folder.normalize("NFC") && !folder.split("/").some(x=>x.startsWith(".")) &&
    folder.split("/").filter(x=>roots.includes(x.toLowerCase())).length===1;
}
export function decide(storage:DurableObjectStorage,a:Decision,now:number){
  const sql=storage.sql;
  if(!sql.exec("SELECT 1 FROM sqlite_master WHERE type='table' AND name='grants_v1'").toArray().length) return null;
  return storage.transactionSync(()=>{
    sql.exec("CREATE TABLE IF NOT EXISTS approvals(ticket TEXT PRIMARY KEY,id TEXT,folder TEXT,mode TEXT,expires INTEGER,active INTEGER)");
    sql.exec("DELETE FROM approvals WHERE expires<=? OR NOT EXISTS(SELECT 1 FROM grants_v1 g WHERE g.id=approvals.id AND g.expires>?)",now,now);
    if(a.op==="current"){
      return sql.exec<Permit>("SELECT a.folder,a.mode,a.ticket,a.expires FROM approvals a JOIN grants_v1 g ON a.id=g.id WHERE a.active=1 AND a.id=? AND g.access=? AND g.until_at>?",a.id,a.access,now).toArray()[0] ?? null;
    }
    if(a.op==="request"){
      sql.exec("DELETE FROM approvals WHERE id=? AND active=0",a.id);
      sql.exec("INSERT INTO approvals SELECT ?,id,?,?,min(expires,?),0 FROM grants_v1 WHERE id=? AND expires>?",a.ticket,a.folder,a.mode,now+600,a.id,now);
    }
    if(a.op==="revoke"){
      sql.exec("DELETE FROM approvals WHERE ticket=?",a.ticket);
      return null;
    }
    if(a.op==="approve"){
      sql.exec("DELETE FROM approvals WHERE active=1 AND id IN (SELECT id FROM approvals WHERE ticket=? AND active=0)",a.ticket);
      if(!sql.exec("UPDATE approvals SET active=1,expires=min(?,(SELECT expires FROM grants_v1 WHERE grants_v1.id=approvals.id)) WHERE ticket=? AND active=0",now+1800,a.ticket).rowsWritten) return null;
    }
    return sql.exec<{folder:string;mode:Mode;host:string;active:number;expires:number;client:string}>("SELECT folder,mode,host,active,a.expires,substr(g.id,1,8) AS client FROM approvals a JOIN grants_v1 g ON a.id=g.id WHERE ticket=?",a.ticket).toArray()[0] ?? null;
  });
}
export async function requestAccess(env:AgentEnv,s:Session,args:Record<string,unknown>){
  const {folder,mode="read"}=args;
  if(typeof folder!=="string" || !validFolder(folder) || !(mode==="read" || (mode==="write" && env.SYNC_WRITE_TOKEN))) throw Error("Specify one sensitive folder and a valid mode");
  const db=await registry(env,s.origin);
  const token=randomToken();
  const row=await db.decision({op:"request",id:s.id,folder,mode,ticket:await digest(token)});
  if(!row) throw Error("Connection expired");
  return JSON.stringify({folder,mode,approval:s.origin+"/access/"+token,valid_minutes:10});
}
const escape=(v:string)=>v.replaceAll("&","&amp;").replaceAll("<","&lt;").replaceAll(">","&gt;");
export async function page(request:Request,env:AgentEnv){
  const url=new URL(request.url);
  const ticket=await digest(url.pathname.slice(8));
  const db=await registry(env,url.origin);
  const headers={"content-type":"text/html; charset=utf-8","cache-control":"no-store","referrer-policy":"no-referrer","content-security-policy":"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"};
  const html=(s:string,status=200)=>new Response('<!doctype html><meta name="viewport" content="width=device-width, initial-scale=1"><title>Folder access</title><style>body{font:17px/1.5 system-ui;max-width:26rem;margin:10vh auto;padding:0 20px;overflow-wrap:anywhere;color-scheme:light dark}button,input{font:inherit;padding:12px;display:block;box-sizing:border-box;width:100%;margin-top:14px}button{cursor:pointer}</style>'+s,{headers,status});
  let row=await db.decision({op:"inspect",ticket});
  if(!row || !("active" in row))return html("This link has expired or was revoked.",410);
  if(request.method==="POST"){
    if(request.headers.get("origin")!==url.origin)return html("Invalid origin",403);
    const form=new URLSearchParams(await readBounded(request,2048)??"");
    if(!owner(env)||!tokensMatch(form.get("owner")??"",owner(env)))return html("Owner credential rejected. Go back to retry.",403);
    const op=form.get("action");
    if(op==="revoke"){
      await db.decision({op,ticket});
      return html("Access closed.");
    }
    if(op!=="approve" || row.active || form.get("mode")!==row.mode)return html("Approval no longer available.",409);
    row=await db.decision({op,ticket});
    if(!row || !("active" in row))return html("Expired",410);
  } else if(request.method!=="GET")return html("Method refused",405);
  const action=row.active?"revoke":"approve";
  const description=row.mode==="read"?"Read only":"Read, create, replace, edit, move within the folder and delete";
  return html(`<h1>${row.active?"Access active":"Allow folder access?"}</h1><h2>${escape(row.folder)}</h2><p><strong>${description}</strong></p><p>${escape(row.host)} · Connection ${escape(row.client)}</p><p>Applies across chats on this connection. ${row.active?"Ends by "+new Date(row.expires*1000).toISOString():"Lasts up to 30 minutes. Reopen this link to revoke."}</p><form method="post"><input type="hidden" name="mode" value="${row.mode}"><label>Owner token<input name="owner" type="password" required autocomplete="off"></label><button name="action" value="${action}">${row.active?"Revoke access":row.mode==="read"?"Allow reading":"Allow reading and writing"}</button></form>`);
}
