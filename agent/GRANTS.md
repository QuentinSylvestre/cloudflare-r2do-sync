# Individual OAuth grants

Use a new, private MCP_OWNER_TOKEN secret (40–128 random printable ASCII characters without spaces)
and set MCP_REQUIRE_GRANTS to 1. Keep the owner secret in a password manager.
Never reuse the old MCP_BEARER. Remove the legacy binding during cutover.
With the required flag, missing owner credentials block access. Deployments
without either new binding retain the legacy shared bearer behavior.

Reconnect each OAuth client using dynamic registration and PKCE. Enter the owner
secret only on the verified consent page. Check the callback host before approving.
A grant permits all tools enabled on this deployment. Access tokens last 15 minutes.
New grants expire after 30 days of inactivity or 90 days from sign-in, whichever
comes first. Authenticated MCP requests and successful refreshes (including
background refreshes) restart the idle timer. Existing fixed grants retain their
original expiry. The admin list shows the current effective expiry.
Refresh tokens rotate on every successful refresh. Reusing a spent refresh token
revokes that grant, including after a lost refresh response. Sign in again to recover.

The owner can GET /admin/grants and DELETE /admin/grants?id=UUID using the owner
secret in an Authorization bearer header. Neither endpoint accepts client tokens.
The list includes the callback host and expiration. Revoke all entries for that
host if uncertain about duplicate connections. Use a fresh owner secret on rotation.
Restoring an old secret can reactivate its unexpired grants. Rollbacks must keep
the grants requirement and omit the old shared bearer.

Test dynamic registration, refresh and reconnection with each actual client before
production rollout. Static header clients need an OAuth-capable adapter.

## Sensitive folder discovery

The private build supplies sensitive folder names. General search, list and
recent calls omit matching components at every depth. Globs do not opt in.
With individual OAuth grants, a direct path or a sensitive folder named in the folder field selects an
uncached view. Nested sensitive folders require their own explicit path.
Legacy shared-bearer clients retain the exclusion. Client instructions govern permission for these calls. Any authorized client
can name a path. Sync and deployment exclusions still apply.

## Instruction edits

The MCP writer protects AGENTS.md at any depth, including case variants.
Use write to create a new file and edit with the latest expected_revision
for a single targeted change. Append, replace_all, overwrite, move and delete
are blocked. Human edits in Obsidian still use the normal sync path.
Previous versions are recoverable through the sync client's file history
while the corresponding snapshots are retained.

An explicit user request authorizes that change. Otherwise the agent must
show the wording and get approval. The server enforces revision and operation
checks. It cannot verify the conversation or judge the meaning of an edit.

## Retrying changes

Every edit requires expected_revision from read or stat. If an edit conflicts,
reread the note and reconcile before submitting a new revision.

Generate a fresh UUID for operation_id for each intended append. Retry with
exactly the same ID, path and text. A confirmed replay does nothing, even if
the note has since changed. Different payloads under the same ID are refused.
If the result is pending or unclear, check the note and its history before
deciding whether another append is needed. Never automatically issue a new ID
after a timeout. Unconfirmed reservations are retained, including failed attempts.

Receipts contain keyed digests and a completion flag. They persist without
expiry in the agent's Durable Object, shared across its clients. Protection
does not span separate agents, cleared storage, a change of sync URL or a
vault key rotation.
