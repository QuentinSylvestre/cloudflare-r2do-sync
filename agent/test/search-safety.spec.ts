import { env, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { SyncApi } from "../../plugin/src/api";
import type { AgentState } from "../src/agent-state";
import { SearchIndex } from "../src/index-store";
import { MAX_FILE_BYTES } from "../src/search";
import { callTool } from "../src/tools";
import { VaultView } from "../src/vault";
import { VaultWriter } from "../src/write";
import { fakeVault, seed, testCrypto } from "./helpers";

async function fixture(sql: SqlStorage, text = "ÉCOLE") {
  const index = new SearchIndex(sql);
  const vault = fakeVault();
  const crypto = await testCrypto();
  await seed(vault, crypto, { "note.md": text });
  const api = new SyncApi({ baseUrl: "https://vault.test", token: "t", http: vault.http });
  const view = new VaultView({ api, writeApi: api, crypto });
  const writer = new VaultWriter({ view, device: "agent" });
  const search = (query = "école", max_results = 20, scope: { folder?: string; glob?: string } = {}) =>
    callTool("search", { query, max_results, ...scope }, { view, index, writable: true, enqueue: (op) => writer.seal([op])[0] });
  return { index, vault, view, writer, search, crypto };
}

const run = (body: (sql: SqlStorage, state: AgentState) => Promise<void>) =>
  runInDurableObject(env.AGENT.getByName(crypto.randomUUID()), (instance: AgentState, state) =>
    body(state.storage.sql, instance)
  );

describe("search coverage", () => {
  it("keeps non-ASCII substring hits after warming, without fetching blobs", () => run(async (sql) => {
    const { search, vault } = await fixture(sql, "ÉCOLE\n\0ÉCOLE");
    expect(await search()).toContain("2 match(es)");
    vault.requests.length = 0;
    const warm = await search();
    expect(warm).toContain("2 match(es)");
    expect(warm).toContain("all 1 searched");
    expect(vault.requests.some((r) => r.includes("/api/blobs/"))).toBe(false);
  }));

  it("rejects an empty query even after warming", () => run(async (sql) => {
    const { search } = await fixture(sql);
    await search();
    await expect(search("")).rejects.toThrow(/non-empty/);
  }));

  it("clamps limits and reports additional lines even in the last note", () => run(async (sql) => {
    const { search } = await fixture(sql, "match\n".repeat(101));
    expect(await search("match", 1)).toContain("budget hit");
    const warm = await search("match", 0);
    expect(warm).toMatch(/^1 match/);
    expect(warm).toContain("more matches");
    expect(await search("match", 500)).toMatch(/^100 match/);
  }));

  it("never counts oversized text as searched", () => run(async (sql) => {
    const { search } = await fixture(sql, "x".repeat(MAX_FILE_BYTES + 1));
    for (let i = 0; i < 2; i++) expect(await search()).toContain("0/1 searched, budget hit");
  }));

  it("counts only the scoped notes reached before the index stops at an extra hit", () => run(async (sql) => {
    const { vault, crypto, search } = await fixture(sql);
    await seed(vault, crypto, {
      "a.md": "outside",
      "in/a.md": "no hit",
      "in/b.md": "match\nmatch",
      "in/c.md": "match",
    });
    await search();
    vault.requests.length = 0;
    const limited = await search("match", 1, { folder: "in" });
    expect(limited).toContain("in/b.md:1");
    expect(limited).toContain("2/3 searched");
    expect(limited).toContain("more matches");
    expect(await search("match", 3, { glob: "in/**" })).toContain("all 3 searched");
    expect(vault.requests.some((r) => r.includes("/api/blobs/"))).toBe(false);
  }));

  it("does not count other folders as coverage for an oversized note", () => run(async (sql) => {
    const { vault, crypto, search } = await fixture(sql);
    await seed(vault, crypto, { "outside.md": "match", "in/big.md": "x".repeat(MAX_FILE_BYTES + 1) });
    for (let i = 0; i < 2; i++) {
      expect(await search("match", 1, { folder: "in" })).toContain("0/1 searched, budget hit");
    }
  }));

  it("reports a coverage gap through a transient outage and retries the same hash", () => run(async (sql) => {
    const { search, vault, index } = await fixture(sql);
    vault.before = async (url) => {
      if (url.startsWith("/api/blobs/")) throw new Error("offline");
    };
    expect(await search()).toContain("no answer, not no match");
    expect(index.status().pending).toBe(1);
    expect(await search()).not.toContain("all");
    vault.before = undefined;
    expect(await search()).toContain("note.md");
    expect(await search()).toContain("all 1 searched");
  }));

  for (const action of ["drop", "newer search"]) {
    it(`fences an older scan across a ${action}`, () => run(async (sql) => {
      const { index, vault, search, crypto } = await fixture(sql);
      let release!: () => void;
      let ready!: () => void;
      const reached = new Promise<void>((resolve) => { ready = resolve; });
      const gate = new Promise<void>((resolve) => { release = resolve; });
      vault.before = async (url) => {
        if (!url.startsWith("/api/blobs/")) return;
        vault.before = undefined;
        ready();
        await gate;
      };
      const old = search();
      await reached;
      if (action === "drop") index.drop();
      else {
        await seed(vault, crypto, { "other.md": "new" });
        await search();
      }
      release();
      await old;
      expect(index.status().head).toBe(action === "drop" ? null : vault.head);
      expect(sql.exec("SELECT id FROM search_cipher_v1").toArray()).toHaveLength(action === "drop" ? 0 : 1);
    }));
  }
});

describe("optional search index", () => {
  it("does not block dispatch if initialization fails", () => run(async (sql, state) => {
    sql.exec("CREATE TABLE unrelated (v TEXT); CREATE INDEX notes ON unrelated(v)");
    await expect(state.call("unknown", {})).rejects.toThrow(/unknown tool/);
  }));

  it("falls back on query failure and keeps a scan result despite failed catch-up", () => run(async (sql) => {
    const { index, search } = await fixture(sql);
    await search();
    index.query = () => { throw new Error("failed query"); };
    index.catchUp = async () => { throw new Error("failed update"); };
    expect(await search()).toContain("note.md:1");
  }));

  it("returns the committed result even if policy cleanup fails", () => run(async (sql) => {
    const { index, view, writer } = await fixture(sql);
    index.retainPolicy = () => { throw new Error("failed cleanup"); };
    const result = await callTool("append", { path: "note.md", text: "once" }, {
      view, index, writable: true, enqueue: (op) => writer.seal([op])[0],
    });
    expect(result).toContain("appended");
    expect(new TextDecoder().decode(await view.read((await view.snapshot()).files["note.md"]))).toBe("ÉCOLE\nonce");
  }));
});

describe("ciphertext search cache", () => {
  const cold = (view: VaultView, index: SearchIndex, query: string) =>
    callTool("search", { query }, { view, index, writable: false,
      enqueue: async () => { throw new Error("read only"); } });

  it("persists only sync ciphertext and restores from the current manifest without blob GETs", () => run(async sql => {
    const { search, vault, view } = await fixture(sql, "private phrase");
    await search("private");
    const { files } = await view.snapshot();
    const rows = sql.exec<{ id: string; body: ArrayBuffer }>("SELECT * FROM search_cipher_v1").toArray();
    expect(rows).toHaveLength(1);
    expect(Object.keys(rows[0]).sort()).toEqual(["body", "id"]);
    expect(rows[0].id).toBe(files["note.md"].c);
    expect(new Uint8Array(rows[0].body)).toEqual(vault.blobs.get(rows[0].id));
    const restarted = new SearchIndex(sql);
    expect(restarted.status().head).toBeNull();
    vault.requests.length = 0;
    expect(await cold(view, restarted, "phrase")).toContain("all 1 searched");
    expect(vault.requests.some(r => r.includes("/api/blobs/"))).toBe(false);
    restarted.drop();
    expect(sql.exec("SELECT id FROM search_cipher_v1").toArray()).toEqual([]);
    expect(restarted.status().rows).toBe(0);
  }));

  it("rejects a corrupted cache entry, falls back and repairs it", () => run(async sql => {
    const { search, view, vault } = await fixture(sql, "trusted");
    await search("trusted");
    sql.exec("UPDATE search_cipher_v1 SET body = zeroblob(length(body))");
    vault.requests.length = 0;
    expect(await cold(view, new SearchIndex(sql), "trusted")).toContain("note.md");
    expect(vault.requests.some(r => r.includes("/api/blobs/"))).toBe(true);
    vault.requests.length = 0;
    expect(await cold(view, new SearchIndex(sql), "trusted")).toContain("all 1 searched");
    expect(vault.requests.some(r => r.includes("/api/blobs/"))).toBe(false);
  }));

  it("prunes newly denied notes before decrypting after restart", () => run(async sql => {
    const { search, vault, crypto } = await fixture(sql, "private");
    await search("private");
    const view = new VaultView({ api: new SyncApi({ baseUrl: "https://vault.test", token: "t", http: vault.http }),
      crypto, deny: "note.md" });
    let opened = false;
    view.readForIndex = async () => { opened = true; throw new Error("denied"); };
    expect(await cold(view, new SearchIndex(sql), "private")).not.toContain("note.md");
    expect(opened).toBe(false);
    expect(sql.exec("SELECT id FROM search_cipher_v1").toArray()).toEqual([]);
  }));

  it("resumes a partial build without refetching stored entries", () => run(async sql => {
    const { vault, view, crypto, index } = await fixture(sql);
    await seed(vault, crypto, { "a.md": "one", "b.md": "two" });
    const snap = await view.snapshot();
    await index.catchUp(view, snap, snap.files, { budget: 1 });
    const next = new SearchIndex(sql);
    vault.requests.length = 0;
    await next.restore(view, snap, snap.files, next.beginSearch());
    expect(next.status().pending).toBe(1);
    expect(await next.catchUp(view, snap, snap.files)).toBe(true);
    expect(vault.requests.filter(r => r.includes("/api/blobs/"))).toHaveLength(1);
  }));

  it("fences a drop during asynchronous rehydration", () => run(async sql => {
    const { search, view } = await fixture(sql);
    await search();
    const snap = await view.snapshot();
    const next = new SearchIndex(sql);
    const load = view.readForIndex.bind(view);
    view.readForIndex = async (entry, cached) => {
      const data = await load(entry, cached);
      next.drop();
      return data;
    };
    await next.restore(view, snap, snap.files, next.beginSearch());
    expect(next.status()).toEqual({ head: null, pending: 0, rows: 0 });
  }));
});
