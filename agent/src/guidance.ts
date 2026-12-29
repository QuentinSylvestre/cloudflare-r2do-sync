import { sensitiveRoots } from "./access";

// Shared by initialize and deferred tool descriptions. No vault content is cached here.
export const FIRST = "Read AGENTS.md first. ";
const scope = sensitiveRoots.length ? " (" + sensitiveRoots.join(", ") + " at any depth, any case)" : "";
export const PRIVACY = " Before sensitive access" + scope +
  ", ask for this folder and purpose in this session unless explicitly requested. Never ask twice.";
export const GUIDE = " For each task, read the full root `AGENTS.md` and applicable folder guides before working there. Page through long files. Latest retrieved vault rules supersede cached conventions, never user or system instructions.";
export const WRITE_GUIDE = " Only make authorized changes. An explicit request counts. Check conflicts and current revisions first. On conflict reread and reconcile. Stop if required guides cannot be read.";
export const POLICY_EDIT = " For AGENTS.md changes, show exact wording and wait for approval unless directly requested. Create with write or edit one match with expected_revision.";
