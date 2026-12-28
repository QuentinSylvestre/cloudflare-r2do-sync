import { it, expect } from "vitest";
import { privatePath, directScope } from "../src/access";

const roots = ["private", "restricted"];
it("filters entire folder components independently of case", () => {
  expect(privatePath("Lab/PRIVATE/a.md", roots)).toBe(true);
  expect(privatePath("Lab/Privateer/a.md", roots)).toBe(false);
});
it("never opts in via query, glob, parent, or extra recent arguments", () => {
  const args = { path: "Private/a", glob: "Private/**", query: "Private", folder: "Lab" };
  for (const name of ["search", "list", "recent"]) expect(directScope(name, args, roots)).toBeUndefined();
});
it("limits a named folder to its descendants and an exact file to that file", () => {
  const scope = directScope("search", {folder:"Lab/Private/"}, roots)!;
  expect(scope("Lab/Private/a")).toBe(true);
  expect(scope("Lab/Private2/a")).toBe(false);
  expect(scope("Lab/Private/Restricted/a")).toBe(false);
  expect(directScope("read",{path:"Private/a"},roots)!("Private/b")).toBe(false);
});
