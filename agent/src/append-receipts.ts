// Keep opaque receipts in the same Durable Object as the writer. No path,
// note text or client-supplied ID is stored. A fresh ID denotes a new append.
import { VaultError } from "./vault";

export async function appendOnce(
  storage: DurableObjectStorage, vault: string, secret: string,
  args: Record<string, unknown>, perform: () => Promise<string>
): Promise<string> {
  const { operation_id: id, path, text } = args;
  if (typeof id !== "string" || !/^[a-zA-Z0-9_-]{16,128}$/.test(id)) {
    throw new VaultError("append requires a fresh operation_id (UUID). Reuse it for retries.");
  }
  if (typeof path !== "string" || typeof text !== "string") throw new VaultError("Expected path and text.");
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey("raw",encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },false,["sign"]);
  const sign = async (parts: string[]) => {
    const bytes = await crypto.subtle.sign("HMAC",key,encoder.encode(JSON.stringify(["append-v1",vault,id,...parts])));
    return Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2,"0")).join("");
  };
  const [receipt, payload] = await Promise.all([sign([]), sign([path,text])]);
  const sql = storage.sql;
  const prior = storage.transactionSync(() => {
    sql.exec("CREATE TABLE IF NOT EXISTS append_v1 (id TEXT PRIMARY KEY, payload TEXT NOT NULL, done INTEGER NOT NULL)");
    const row = sql.exec<{payload:string;done:number}>("SELECT payload,done FROM append_v1 WHERE id=?",receipt).toArray()[0];
    if (!row) sql.exec("INSERT INTO append_v1 VALUES(?,?,0)",receipt,payload);
    return row;
  });
  if (prior) {
    if (prior.payload !== payload) throw new VaultError("operation_id already used for a different append.");
    if (!prior.done) throw new VaultError("Append pending or unconfirmed. Read the note before taking further action. Do not retry with a new ID.");
    return "Append already committed. No additional change.";
  }
  // Persist before remote I/O. A crash or unresolved commit leaves a pending
  // receipt; replay must never guess that an absent acknowledgement means failure.
  await storage.sync();
  const summary = await perform();
  sql.exec("UPDATE append_v1 SET done=1 WHERE id=?",receipt);
  await storage.sync();
  return summary;
}
