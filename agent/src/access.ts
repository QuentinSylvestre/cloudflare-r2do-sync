// Supplied by the deployment. Never infer permission from a glob or query text.
export const sensitiveRoots: readonly string[] = [];

export function privatePath(path: string, roots = sensitiveRoots): boolean {
  return path.normalize("NFC").toLowerCase().split("/").some(p => roots.includes(p));
}

// Ordinary discovery always uses the filtered view. Direct calls get a fresh
// view restricted to the named files or folder, without the shared search cache.
export function directScope(name: string, args: Record<string, unknown>, roots = sensitiveRoots) {
  if (name === "recent") return;
  if (name === "list" || name === "search") {
    if (typeof args.folder !== "string" || !privatePath(args.folder, roots)) return;
    const folder = args.folder.normalize("NFC").replace(/\/+$/, "");
    return (path: string) => {
      const p = path.normalize("NFC");
      return p.startsWith(folder + "/") && !privatePath(p.slice(folder.length + 1), roots);
    };
  }
  const values = name === "move" ? [args.from, args.to] : [args.path];
  const files = values.filter((x): x is string => typeof x === "string").map(x => x.normalize("NFC"));
  if (files.some(p => privatePath(p, roots))) return (path: string) => files.includes(path.normalize("NFC"));
}
