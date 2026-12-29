import { describe, it, expect } from "vitest";
import {
  handleMcp,
  MAX_REQUEST_BYTES,
  PREFERRED_VERSION,
  preamble,
  STATIC_INSTRUCTIONS,
  SUPPORTED_VERSIONS,
  type McpHandlers,
} from "../src/mcp";

const rpc = async (
  body: unknown,
  handlers: Partial<McpHandlers> = {},
  init: RequestInit = {}
): Promise<Response> =>
  handleMcp(
    new Request("https://agent.test/mcp", {
      method: "POST",
      body: typeof body === "string" || body instanceof Uint8Array ? body : JSON.stringify(body),
      ...init,
    }),
    {
      call: handlers.call ?? (async () => "ok"),
      writable: handlers.writable ?? (async () => false),
      timezone: handlers.timezone ?? "UTC",
    }
  );

const req = (method: string, params?: unknown, id: string | number = 1) => ({
  jsonrpc: "2.0",
  id,
  method,
  ...(params === undefined ? {} : { params }),
});

describe("initialize", () => {
  it("echoes a protocol version it supports", async () => {
    for (const version of SUPPORTED_VERSIONS) {
      const res = await rpc(req("initialize", { protocolVersion: version, capabilities: {} }));
      const body = await res.json<{ result: { protocolVersion: string } }>();
      expect(body.result.protocolVersion).toBe(version);
    }
  });

  it("answers with its own version when the client asks for one it does not know", async () => {
    const res = await rpc(req("initialize", { protocolVersion: "1999-01-01" }));
    const body = await res.json<{ result: { protocolVersion: string; serverInfo: { name: string } } }>();
    expect(body.result.protocolVersion).toBe(PREFERRED_VERSION);
    expect(body.result.serverInfo.name).toBe("obsidian-vault-agent");
  });

  it("declares the tools capability", async () => {
    const res = await rpc(req("initialize", {}));
    const body = await res.json<{ result: { capabilities: Record<string, unknown> } }>();
    expect(body.result.capabilities).toMatchObject({ tools: { listChanged: false } });
  });
});

describe("transport", () => {
  it("answers JSON, never SSE", async () => {
    const res = await rpc(req("ping"));
    expect(res.headers.get("content-type")).toBe("application/json");
  });

  // Answering 406 when `Accept` omits text/event-stream is the single most reported MCP
  // interop failure. A server that never streams has nothing to negotiate, so it must not care.
  it("serves a client that accepts only JSON", async () => {
    const res = await rpc(req("ping"), {}, { headers: { accept: "application/json" } });
    expect(res.status).toBe(200);
  });

  it("serves a client that sends no Accept header at all", async () => {
    const res = await rpc(req("ping"));
    expect(res.status).toBe(200);
  });

  it("refuses GET and DELETE with 405, which the spec sanctions", async () => {
    for (const method of ["GET", "DELETE"]) {
      const res = await handleMcp(new Request("https://agent.test/mcp", { method }), {
        call: async () => "",
        writable: async () => false,
        timezone: "UTC",
      });
      expect(res.status).toBe(405);
      expect(res.headers.get("allow")).toBe("POST");
    }
  });

  it("answers a notification with 202 and no body, never a JSON-RPC response", async () => {
    const res = await rpc({ jsonrpc: "2.0", method: "notifications/initialized" });
    expect(res.status).toBe(202);
    expect(await res.text()).toBe("");
  });

  it("responds to ping with an empty result", async () => {
    const body = await (await rpc(req("ping"))).json<{ result: unknown }>();
    expect(body.result).toEqual({});
  });
});

describe("errors", () => {
  it("rejects malformed UTF-8 in a write argument before dispatch", async () => {
    const message = req("tools/call", { name: "append", arguments: { path: "note.md", text: "!" } });
    const bytes = new TextEncoder().encode(JSON.stringify(message));
    bytes[bytes.indexOf(0x21)] = 0xff;
    const calls: unknown[] = [];
    const res = await rpc(bytes, { call: async (_name, args) => { calls.push(args); return "ok"; } });
    expect(calls).toEqual([]);
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({
      jsonrpc: "2.0", id: null, error: { code: -32700, message: "request body is not JSON" },
    });
  });

  it("accepts a leading BOM and preserves a genuinely encoded replacement character", async () => {
    const args = { path: "note.md", text: "a\uFFFDb" };
    const message = req("tools/call", { name: "append", arguments: args });
    const bytes = new TextEncoder().encode("\uFEFF" + JSON.stringify(message));
    const calls: unknown[] = [];
    const res = await rpc(bytes, { call: async (_name, received) => { calls.push(received); return "ok"; } });
    expect(res.status).toBe(200);
    expect(calls).toEqual([args]);
  });

  it("400s a body that is not JSON, as a parse error", async () => {
    const res = await rpc("{not json");
    expect(res.status).toBe(400);
    expect(await res.json()).toMatchObject({ error: { code: -32700 } });
  });

  it("400s a message that is not JSON-RPC 2.0", async () => {
    const res = await rpc({ id: 1, method: "ping" });
    expect(res.status).toBe(400);
    expect(await res.json()).toMatchObject({ error: { code: -32600 } });
  });

  it("reports an unknown method as -32601, over HTTP 200", async () => {
    const res = await rpc(req("resources/list"));
    // The transport succeeded; the envelope carries the failure.
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ error: { code: -32601 } });
  });

  it("reports an unknown tool as -32602", async () => {
    const res = await rpc(req("tools/call", { name: "rm_rf", arguments: {} }));
    expect(await res.json()).toMatchObject({ error: { code: -32602, message: /Unknown tool/ } });
  });

  it("reports a missing tool name as -32602", async () => {
    expect(await (await rpc(req("tools/call", { arguments: {} }))).json()).toMatchObject({
      error: { code: -32602 },
    });
  });

  // The dividing line: a tool that RAN and failed is a result the model can act on, not a
  // protocol fault. A JSON-RPC error would be terminal to the client and teach the model nothing.
  it("returns a tool failure as isError, not as a JSON-RPC error", async () => {
    const res = await rpc(req("tools/call", { name: "read", arguments: { path: "nope.md" } }), {
      call: async () => {
        throw new Error('no note at "nope.md"');
      },
    });
    const body = await res.json<{ result: { isError: boolean; content: { text: string }[] }; error?: unknown }>();
    expect(body.error).toBeUndefined();
    expect(body.result.isError).toBe(true);
    expect(body.result.content[0].text).toContain("no note at");
  });

  it("preserves the request id on every answer", async () => {
    const body = await (await rpc(req("ping", undefined, "abc-123"))).json<{ id: string }>();
    expect(body.id).toBe("abc-123");
  });
});

describe("tools/list", () => {
  it("advertises only the read tools on a read-only deployment", async () => {
    const res = await rpc(req("tools/list"), { writable: async () => false });
    const body = await res.json<{ result: { tools: { name: string; annotations: { readOnlyHint: boolean } }[] } }>();
    expect(body.result.tools.map((t) => t.name)).toEqual(["search", "recent", "read", "list", "stat"]);
    expect(body.result.tools.every((t) => t.annotations.readOnlyHint)).toBe(true);
  });

  it("advertises the write tools once a write credential exists", async () => {
    const res = await rpc(req("tools/list"), { writable: async () => true });
    const body = await res.json<{ result: { tools: { name: string; title: string }[] } }>();
    expect(body.result.tools.map((t) => t.name)).toEqual([
      "search",
      "recent",
      "read",
      "list",
      "stat",
      "append",
      "edit",
      "write",
      "move",
      "delete",
    ]);
    for (const tool of body.result.tools) expect(tool.title).toBeTruthy();
  });

  it("answers a call to the unregistered tool as an unknown tool", async () => {
    let called = false;
    const res = await rpc(
      req("tools/call", { name: "unknown", arguments: { path: "a.md", content: "x" } }),
      {
        writable: async () => true,
        call: async () => {
          called = true;
          return "replaced a.md";
        },
      }
    );
    const body = await res.json<{ error?: { code: number; message: string } }>();
    expect(body.error).toEqual({ code: -32602, message: "Unknown tool: unknown" });
    expect(called).toBe(false);
  });

  it("refuses a write tool call that is not advertised", async () => {
    // The gate is the tool itself, not merely the listing: a client may call anything.
    const res = await rpc(req("tools/call", { name: "append", arguments: { path: "a.md", text: "x" } }), {
      writable: async () => false,
      call: async () => {
        throw new Error("this connector is read-only; it cannot change the vault");
      },
    });
    const body = await res.json<{ result: { isError: boolean } }>();
    expect(body.result.isError).toBe(true);
  });
});

describe("vault guidance", () => {
  it("initializes without reading or embedding any vault content", async () => {
    let calls = 0;
    const res = await rpc({jsonrpc:"2.0",id:1,method:"initialize",params:{}}, {
      timezone:"America/Chicago",
      call:async()=>{calls++;return "private note";}
    });
    const {result}=await res.json<{result:{instructions:string}}>();
    expect(calls).toBe(0);
    expect(result.instructions).toBe(preamble("America/Chicago"));
    expect(result.instructions.startsWith(STATIC_INSTRUCTIONS)).toBe(true);
    expect(result.instructions).toContain("Vault timezone: America/Chicago.");
    expect(result.instructions).toContain("On conflict reread");
    expect(result.instructions).toContain("exact wording");
    expect(result.instructions.length).toBeLessThan(1100);
  });
});

describe("request bodies are bounded before they are parsed", () => {
  it("applies the stream limit before rejecting malformed UTF-8", async () => {
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(Uint8Array.of(0xff));
        controller.enqueue(new Uint8Array(MAX_REQUEST_BYTES));
        controller.close();
      },
    });
    const res = await rpc("", {}, { body, duplex: "half" } as RequestInit);
    expect(res.status).toBe(413);
  });

  // F2 of the 2026-08-31 security review. `request.json()` buffers whatever arrives, and
  // Cloudflare accepts bodies far larger than the 128 MB isolate — so an authenticated caller
  // could terminate the Worker rather than get an error it can act on.
  const oversized = (): string => JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping", pad: "x".repeat(MAX_REQUEST_BYTES) });

  it("refuses an oversized body with 413, without parsing it", async () => {
    let called = false;
    const res = await rpc(oversized(), { call: async () => { called = true; return "ok"; } });
    expect(res.status).toBe(413);
    const body = (await res.json()) as { error: { message: string } };
    expect(body.error.message).toContain("larger than");
    // Nothing downstream ran: the DO is never reached, which is the point of the cap.
    expect(called).toBe(false);
  });

  // A chunked body carries no Content-Length, so a header check alone would let it through.
  it("counts the stream, not the header", async () => {
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        const chunk = new TextEncoder().encode("x".repeat(64 * 1024));
        for (let i = 0; i < 20; i++) controller.enqueue(chunk);
        controller.close();
      },
    });
    const res = await handleMcp(
      new Request("https://agent.test/mcp", { method: "POST", body: stream, duplex: "half" } as RequestInit),
      { call: async () => "ok", writable: async () => false, timezone: "UTC" }
    );
    expect(res.status).toBe(413);
  });

  // A lying header is still refused early — cheaply, before a byte is read.
  it("refuses a body whose stated length is already over the cap", async () => {
    const res = await handleMcp(
      new Request("https://agent.test/mcp", {
        method: "POST",
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" }),
        headers: { "content-length": String(MAX_REQUEST_BYTES + 1) },
      }),
      { call: async () => "ok", writable: async () => false, timezone: "UTC" }
    );
    expect(res.status).toBe(413);
  });

  it("still serves a body just under the cap", async () => {
    // Same shape as the oversized one, a comfortable margin below the line.
    const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping", pad: "x".repeat(1000) });
    const res = await rpc(body);
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ result: {} });
  });
});
