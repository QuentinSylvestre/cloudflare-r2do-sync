import { decide, permitted, privatePath, type Decision, type Session } from "./access";
import { registry } from "./grants";
import { grants, type Action } from "./grants";
/**
 * The agent's single stateful point.
 *
 * Every tool call is routed through one instance, which buys three things at once: the
 * decrypted path map is cached across a search→read→read burst instead of being re-fetched
 * per call; writes are serialised, so two tool calls in one turn cannot race each other into
 * a CAS fight; and a burst of captures coalesces into one snapshot rather than one per
 * keystroke. Manifests are ~353 KB, so per-call commits at chat cadence would bloat history
 * for nothing — and not creating the waste beats collecting it later.
 */
import { DurableObject } from "cloudflare:workers";
import { SyncApi } from "../../plugin/src/api";
import { VaultCrypto } from "../../plugin/src/crypto";
import { optionalIndex, SearchIndex, type IndexStatus } from "./index-store";
import { callTool, type ToolContext } from "./tools";
import { resolveZone } from "./tz";
import { fetchHttp, StoredVaultMarks, VaultView } from "./vault";
import { VaultWriter, type WriteOp, type WriteResult } from "./write";
import type { AgentEnv } from "./env";

/**
 * How long a write waits for company before it commits.
 *
 * Long enough that several `append`s in one chat turn land in one snapshot; short enough that
 * a single capture still feels immediate. The caller awaits the flush either way, so the
 * result it reports is a real committed head, never an optimistic "queued".
 */
export const WRITE_DEBOUNCE_MS = 2000;

/**
 * The note carrying the owner's standing instructions for this agent.
 *
 * A note rather than a deploy-time binding, because it is *preference*, not policy: the owner
 * edits it in Obsidian on any device, it syncs, history versions it, and on a writable
 * deployment the agent can update its own instructions with an ordinary `edit` — no redeploy,
 * ever. Security policy takes the opposite route and stays in bindings.
 *
 * The name is fixed. A configurable filename would be a knob with one caller, which is exactly
 * the speculative flag the simplicity rule bans.
 */
export const INSTRUCTIONS_NOTE = "AGENTS.md";

export class AgentState extends DurableObject<AgentEnv> {
  async decision(action:Decision) {
    return decide(this.ctx.storage,action,Math.floor(Date.now()/1000));
  }
  async grant(action: Action) {
    return grants(this.ctx.storage,action,Math.floor(Date.now()/1000));
  }
  #view: VaultView | null = null;
  #writer: VaultWriter | null = null;
  #pending: WriteOp[] = [];
  #flush: Promise<Promise<WriteResult>[]> | null = null;

  async #ready(): Promise<{ view: VaultView; writer: VaultWriter }> {
    if (this.#view === null || this.#writer === null) {
      const crypto = await VaultCrypto.fromText(this.env.VAULT_MASTER_KEY);
      // Another call may have initialized the shared writer while deriving the key.
      if (this.#view !== null && this.#writer !== null) return { view: this.#view, writer: this.#writer };
      const client = (token: string) =>
        new SyncApi({ baseUrl: this.env.SYNC_URL, token, http: fetchHttp });
      const write = this.env.SYNC_WRITE_TOKEN;
      // One value, threaded to both: the reader hides the config directory's contents and the
      // writer refuses to write into it, and they must be deciding about the same directory.
      const configDir =
        this.env.VAULT_CONFIG_DIR !== undefined && this.env.VAULT_CONFIG_DIR !== ""
          ? this.env.VAULT_CONFIG_DIR
          : ".obsidian";
      this.#view = new VaultView({
        api: client(this.env.SYNC_TOKEN),
        writeApi: write === undefined || write === "" ? null : client(write),
        crypto,
        configDir,
        deny: this.env.AGENT_DENY,
        restrict: path=>privatePath(path),
        // In this object's storage, so "an authenticated policy was read" outlives the isolate
        // and the deploy. Scoped by server and key id: re-pointing the deployment starts clean.
        marks: new StoredVaultMarks(this.ctx.storage.sql, `${this.env.SYNC_URL} ${crypto.keyId}`),
      });
      this.#writer = new VaultWriter({
        view: this.#view,
        device: this.env.AGENT_DEVICE ?? "agent",
        configDir,
      });
    }
    return { view: this.#view, writer: this.#writer };
  }

  #index: SearchIndex | null = null;

  #searchIndex(): SearchIndex {
    this.#index ??= new SearchIndex(this.ctx.storage.sql);
    return this.#index;
  }

  /** Runs one tool call. Called over RPC from the Worker's MCP layer. */
  async call(name: string, args: Record<string, unknown>,session?:Session): Promise<string> {
    const target=name==="move"?args.from:name==="list"||name==="search"?args.folder:args.path;
    if(session && typeof target==="string" && privatePath(target)){
      return this.scopedCall(name,args,session,target);
    }
    // Fence even a cold start: an admin drop can run while the key is derived.
    const cache = optionalIndex(() => {
      const index = this.#searchIndex();
      return { index, generation: name === "search" ? index.beginSearch() : undefined };
    });
    const { view, writer } = await this.#ready();
    const ctx: ToolContext = {
      view,
      writable: view.writable,
      enqueue: (op) => this.#enqueue(writer, op),
      ...cache,
      tz: resolveZone(this.env.AGENT_TZ),
    };
    return callTool(name, args, ctx);
  }

  // One view per sensitive call. Never mix permissions, queued writes or search rows.
  private async scopedCall(name:string,args:Record<string,unknown>,session:Session,target:string){
    const db=await registry(this.env,session.origin);
    const current=()=>db.decision({op:"current",access:session.access,id:session.id});
    const permit=await current();
    if(!permit || !("ticket" in permit) || !(target===permit.folder || permitted(target,permit.folder))) throw Error("Folder approval required");
    const authorize=async()=>{
      const latest=await current();
      if(!latest || !("ticket" in latest) || latest.ticket!==permit.ticket) throw Error("Folder access expired or revoked");
    };
    const crypto=await VaultCrypto.fromText(this.env.VAULT_MASTER_KEY);
    const client=(token:string)=>new SyncApi({baseUrl:this.env.SYNC_URL,token,http:fetchHttp});
    const configDir=this.env.VAULT_CONFIG_DIR || ".obsidian";
    const writable=permit.mode==="write" && !!this.env.SYNC_WRITE_TOKEN;
    const view=new VaultView({
      api:client(this.env.SYNC_TOKEN),crypto,configDir,
      writeApi:writable?client(this.env.SYNC_WRITE_TOKEN!):null,
      deny:this.env.AGENT_DENY,
      restrict:path=>!permitted(path,permit.folder),
      marks:new StoredVaultMarks(this.ctx.storage.sql,`${this.env.SYNC_URL} ${crypto.keyId}`)
    });
    const writer=new VaultWriter({view,configDir,device:this.env.AGENT_DEVICE??"agent",authorize});
    const result=await callTool(name,args,{view,writable,tz:resolveZone(this.env.AGENT_TZ),
      enqueue:async op=>{
        if(!writable) throw Error("Read only");
        await authorize();
        return writer.seal([op])[0];
      }});
    await authorize();
    return result;
  }

  /** Drops the search index. It holds nothing that is not in R2, so this only costs a rebuild. */
  async dropIndex(): Promise<IndexStatus> {
    const index = this.#searchIndex();
    index.drop();
    return index.status();
  }

  async indexStatus(): Promise<IndexStatus> {
    return this.#searchIndex().status();
  }

  /**
   * The owner's standing instructions, or "" when the vault has none.
   *
   * Read through the **scoped** snapshot, so the shared exclude policy applies to it exactly
   * as it does to every other note: a hidden `AGENTS.md` is simply absent, and the agent never
   * gains a second, unfiltered way to read a path.
   *
   * It is bytes handed to the model, never parsed as configuration — it cannot un-hide a path,
   * widen scope or change a tool. Enforcement stays in the policy; prose stays advisory.
   */
  async instructions(): Promise<string> {
    const { view } = await this.#ready();
    const { files } = await view.snapshot();
    const entry = files[INSTRUCTIONS_NOTE];
    if (entry === undefined) return "";
    const bytes = await view.read(entry);
    // Binary here means somebody put something odd at that path; serving mojibake as standing
    // instructions is worse than having none.
    if (bytes.includes(0)) return "";
    return new TextDecoder().decode(bytes);
  }

  /** Which tools this deployment advertises. A read-only agent never mentions the write ones. */
  async writable(): Promise<boolean> {
    const { view } = await this.#ready();
    return view.writable;
  }

  /**
   * Adds one op to the open batch and resolves when that batch commits.
   *
   * The batch is captured *after* the debounce, so anything queued while the timer runs joins
   * it. `#flush` is cleared before the commit runs, so an op arriving during the commit opens
   * the next batch rather than joining one that has already been sealed.
   */
  async #enqueue(writer: VaultWriter, op: WriteOp): Promise<WriteResult> {
    const index = this.#pending.push(op) - 1;
    const mine = this.#flush ??= (async () => {
      await new Promise((resolve) => setTimeout(resolve, WRITE_DEBOUNCE_MS));
      const batch = this.#pending;
      this.#pending = [];
      this.#flush = null;
      return writer.seal(batch);
    })();
    return (await mine)[index];
  }
}
