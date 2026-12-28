# Individual OAuth grants

Use a new, private MCP_OWNER_TOKEN secret (40–128 random printable ASCII characters without spaces)
and set MCP_REQUIRE_GRANTS to 1. Keep the owner secret in a password manager.
Never reuse the old MCP_BEARER. Remove the legacy binding during cutover.
With the required flag, missing owner credentials block access. Deployments
without either new binding retain the legacy shared bearer behavior.

Reconnect each OAuth client using dynamic registration and PKCE. Enter the owner
secret only on the verified consent page. Check the callback host before approving.
A grant permits all tools enabled on this deployment. Access tokens last 15 minutes.
Refresh tokens rotate within a fixed 30-day grant. Reusing a spent refresh token
revokes that grant, including after a lost refresh response. Sign in again to recover.

The owner can GET /admin/grants and DELETE /admin/grants?id=UUID using the owner
secret in an Authorization bearer header. Neither endpoint accepts client tokens.
The list includes the callback host and expiration. Revoke all entries for that
host if uncertain about duplicate connections. Use a fresh owner secret on rotation.
Restoring an old secret can reactivate its unexpired grants. Rollbacks must keep
the grants requirement and omit the old shared bearer.

Test dynamic registration, refresh and reconnection with each actual client before
production rollout. Static header clients need an OAuth-capable adapter.

## Optional folder approvals

Configure sensitiveRoots in a private build with lowercase folder names.
A matching path component is hidden at every depth. A request_access link
expires after ten minutes. A link by itself grants nothing. Review the exact
folder, connection and mode before entering the owner secret. Approval is
connection-wide, including other chats. Reopen the link to revoke early.
One approval per connection is active for at most thirty minutes. New approvals
replace the previous approval. A new pending request invalidates the prior link
for a pending request only. Grant revocation also invalidates folder access.

Use exact vault-relative paths, including case. Supply folder to search or list.
General searches and recent notes exclude sensitive folders. Scoped calls skip
the shared index. Other sensitive roots nested inside the approved folder stay
hidden. The approval database stores the requested folder path and expiry,
without note contents. Expired rows are ignored and pruned on subsequent access.
