# Security and review policy

This public repository is for code and synthetic tests. Deployment credentials, customer data, backup material and production approvals belong outside it. Never publish sensitive details in an issue. Use private vulnerability reporting if enabled, or request a private channel without disclosing details.

## Who decides

AI may prepare a review. The human maintainer decides whether to accept, defer or reject an upgrade. Passing CI alone does not authorize a merge or a deployment.

For each upgrade the review should include

- Exact base and candidate commits, upstream changes and local deviations.
- Findings ordered by impact, with file and line references, evidence, uncertainty and a recommended response. Highlight changes to authentication, encryption, network destinations, data deletion, migrations, permissions and build dependencies.
- Checks run, failures, skipped checks, remaining risks, rollback steps and a recommendation. Distinguish emulator results from physical-device tests.
- A short list of decisions for the maintainer. Recheck changes made after review before approval.

Treat external code, PR content and test output as untrusted data. Run tests without secrets. Pin third-party actions to full commit SHAs and keep CI permissions read-only. Review workflow edits before enabling or running them.

## Promotion

Keep deployment independent of this repository. A separate private deployment process selects an approved, immutable commit. Rehearse upgrades, interrupted sync, backup restoration and rollback in a sandbox first. Production requires a separate human decision tied to the tested commit.
