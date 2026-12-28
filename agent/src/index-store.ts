/**
 * SQLite holds only copies of encrypted sync blobs keyed by their ciphertext digest.
 * The authenticated, policy-filtered manifest is always the source of paths and versions.
 * The searchable projection, policy and scan cursor live only in this Durable Object.
 */
import type { FileEntry } from "../../plugin/src/types";
import {
  collectLines,
  type SearchPlan,
  isProbablyText,
  MAX_FILE_BYTES,
  type SearchHit,
  type SearchResult,
} from "./search";

/** All the index needs from the vault. Narrow on purpose: it reads bytes, nothing more. */
export type BlobReader = {
  read(entry: FileEntry): Promise<Uint8Array>;
  readForIndex?(entry: FileEntry, cached?: Uint8Array): Promise<{ bytes: Uint8Array; cipher: Uint8Array }>;
};

/**
 * Notes read into one catch-up when nothing else is spending. Bounds the work, not the
 * eventual coverage — a large vault converges over a handful of questions.
 *
 * A caller that has already fetched blobs in the same invocation must pass what is left of
 * `BLOB_BUDGET` instead; see `search`, which scans and then catches up in one invocation.
 */
export const INDEX_CHUNK = 25;

/**
 * What an index describes: one snapshot (`head`) seen under one policy (`policy`, the view's
 * fingerprint). Kept as two fields, never one joined string, so "same policy" is a comparison of
 * the policy itself and cannot be confused by a separator inside a glob.
 */
export interface IndexKey {
  head: string;
  policy: string;
}

export interface IndexStatus {
  /** The head the index fully describes, or null while it is still catching up. */
  head: string | null;
  /** Searchable paths in this isolate. A cold cache has no verified rows yet. */
  rows: number;
  /** Notes still to read before the index matches the current head. */
  pending: number;
}

/** Only cache operations belong here. Policy reads and admin operations must fail loudly. */
export function optionalIndex<T>(operation: () => T): T | undefined {
  try {
    return operation();
  } catch {
    console.warn("Search index unavailable");
    return undefined;
  }
}

// Bound decoded text, path count and local decryption work independently of network reads.
const MAX_TEXT_BYTES = 12 * 1024 * 1024;
const MAX_NOTES = 4096;
const RESTORE_CHUNK = 128;

export class SearchIndex {
  readonly #sql: SqlStorage;
  readonly #notes = new Map<string, { hash: string; text: string }>();
  #policy: string | null = null;
  #head: string | null = null;
  #generation = 0;
  #next = "";
  #pending = 0;

  constructor(sql: SqlStorage) {
    this.#sql = sql;
    // Legacy tables contain paths, plaintext, hashes and policy strings. Discard, never migrate.
    sql.exec(`
      DROP TABLE IF EXISTS notes;
      DROP TABLE IF EXISTS index_meta;
      CREATE TABLE IF NOT EXISTS search_cipher_v1 (id TEXT PRIMARY KEY, body BLOB NOT NULL);
    `);
  }

  drop(): void {
    this.beginSearch();
    this.#notes.clear();
    this.#head = null;
    this.#pending = 0;
    this.#next = "";
    this.#sql.exec("DELETE FROM search_cipher_v1");
  }

  // One SearchIndex per Durable Object. Awaited work must still own this generation
  // before changing either cache. An isolate restart also ends its in-flight calls.
  beginSearch(): string {
    return String(++this.#generation);
  }

  #holds(generation: string): boolean {
    return String(this.#generation) === generation;
  }

  retainPolicy(policy: string): void {
    if (this.#policy !== null && this.#policy !== policy) this.drop();
    this.#policy = policy;
  }

  status(files?: Record<string, FileEntry>): IndexStatus {
    const pending = files === undefined ? this.#pending : this.#outstanding(files).length;
    return { head: this.#head, rows: this.#notes.size, pending };
  }

  #outstanding(files: Record<string, FileEntry>): string[] {
    return Object.keys(files)
      .filter(path => indexable(path, files[path]) && this.#notes.get(path)?.hash !== files[path].h)
      .sort((a, b) => files[b].mtime - files[a].mtime || a.localeCompare(b));
  }

  // Reconcile only against currently visible entries. Never discover a path from SQLite.
  #prepare(files: Record<string, FileEntry>): Set<string> | null {
    let bytes = 0;
    let count = 0;
    const live = new Set<string>();
    for (const [path, entry] of Object.entries(files)) {
      if (!indexable(path, entry)) continue;
      bytes += entry.size;
      if (++count > MAX_NOTES || bytes > MAX_TEXT_BYTES) {
        this.drop();
        this.#pending = this.#outstanding(files).length;
        return null;
      }
      if (entry.c) live.add(entry.c);
    }
    for (const [path, row] of this.#notes) {
      const entry = files[path];
      if (!entry || !indexable(path, entry) || row.hash !== entry.h) this.#notes.delete(path);
    }
    const stored = new Set<string>();
    for (const { id } of this.#sql.exec<{ id: string }>("SELECT id FROM search_cipher_v1").toArray()) {
      if (live.has(id)) stored.add(id);
      else this.#sql.exec("DELETE FROM search_cipher_v1 WHERE id = ?", id);
    }
    return stored;
  }

  /** Rehydrate from local ciphertext before paying for a remote scan. */
  async restore(view: BlobReader, key: IndexKey, files: Record<string, FileEntry>, generation: string): Promise<void> {
    if (!this.#holds(generation) || this.isCurrent(key)) return;
    // A policy change drops the old generation. Let the caller fall back until
    // the next request rather than resuming work fenced by that drop.
    this.retainPolicy(key.policy);
    if (!this.#holds(generation)) return;
    this.#head = null;
    const stored = this.#prepare(files);
    if (!stored || !view.readForIndex) return;
    const outstanding = this.#outstanding(files);
    this.#pending = outstanding.length;
    let remaining = RESTORE_CHUNK;
    for (const path of outstanding) {
      const entry = files[path];
      if (!entry.c || !stored.has(entry.c)) continue;
      if (remaining-- === 0) break;
      const row = this.#sql.exec<{ body: ArrayBuffer }>(
        "SELECT body FROM search_cipher_v1 WHERE id = ? AND length(body) = ?", entry.c, entry.size + 16
      ).toArray()[0];
      const data = row && await view.readForIndex(entry, new Uint8Array(row.body)).catch(() => null);
      if (!this.#holds(generation)) return;
      if (!data) {
        this.#sql.exec("DELETE FROM search_cipher_v1 WHERE id = ?", entry.c);
        continue;
      }
      this.#notes.set(path, { hash: entry.h, text: new TextDecoder().decode(data.bytes) });
      this.#pending--;
    }
    if (this.#pending === 0) this.#head = key.head;
  }

  async catchUp(
    view: BlobReader,
    key: IndexKey,
    files: Record<string, FileEntry>,
    opts: { budget?: number; generation?: string } = {}
  ): Promise<boolean> {
    if (opts.generation !== undefined && !this.#holds(opts.generation)) return false;
    this.retainPolicy(key.policy);
    const generation = this.beginSearch();
    this.#head = null;
    const stored = this.#prepare(files);
    if (!stored) return false;
    const outstanding = this.#outstanding(files);
    this.#pending = outstanding.length;
    const missing = outstanding.filter(path => !stored.has(files[path].c ?? ""));
    const start = Math.max(0, missing.indexOf(this.#next));
    const count = Math.min(missing.length, opts.budget ?? INDEX_CHUNK, INDEX_CHUNK);
    for (let i = 0; i < count; i++) {
      const path = missing[(start + i) % missing.length];
      const entry = files[path];
      const data = entry.c && view.readForIndex
        ? await view.readForIndex(entry).catch(() => null)
        : await view.read(entry).then(bytes => ({ bytes, cipher: undefined })).catch(() => null);
      if (!this.#holds(generation)) return false;
      if (!data || data.bytes.byteLength > MAX_FILE_BYTES) continue;
      if (data.cipher && entry.c && !stored.has(entry.c)) {
        this.#sql.exec("INSERT OR REPLACE INTO search_cipher_v1 (id, body) VALUES (?, ?)", entry.c, data.cipher);
        stored.add(entry.c);
      }
      this.#notes.set(path, { hash: entry.h, text: new TextDecoder().decode(data.bytes) });
      this.#pending--;
    }
    this.#next = count < missing.length ? missing[(start + count) % missing.length] : "";
    if (this.#pending === 0) this.#head = key.head;
    return this.#pending === 0;
  }

  isCurrent(key: IndexKey): boolean {
    return this.#policy === key.policy && this.#head === key.head;
  }

  query(plan: SearchPlan): SearchResult {
    const paths = [...this.#notes.keys()].filter(path => plan.includes(path)).sort();
    const hits: SearchHit[] = [];
    let scanned = 0;
    let more = false;
    for (const path of paths) {
      scanned++;
      if (collectLines(plan, hits, path, this.#notes.get(path)!.text)) {
        more = true;
        break;
      }
    }
    return { hits, scanned, spent: 0, candidates: paths.length, more, source: "index" };
  }
}

function indexable(path: string, entry: FileEntry): boolean {
  return isProbablyText(path) && entry.size <= MAX_FILE_BYTES;
}
