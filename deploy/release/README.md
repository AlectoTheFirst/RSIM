# Security and recovery candidate

This candidate changes the installed API, clients, identity system, device trust, store and deployment layout together. It is for qualification. Production activation requires the signed site decision, successful independent recovery and separate deployment approval.

## What changes

- The API requires authentication on every interface. The browser uses a secure session. CLI, terminal and stdio MCP clients use verified HTTPS and a private profile containing a path to an expiring credential. Keep the token itself out of the command line, environment and URL. Install all three commands from the same client package.
- Send authenticated operations to `POST /v1/operations`. The installed schema is in `crates/rsim-api/installed.openapi.json`. MCP uses `POST /mcp`. Retire old GET selectors, embedded arguments, direct store clients, raw collection readers, old saved links and compatibility redirects. Reissue links for the intended identity after cutover.
- Enroll local administrators through a verified ceremony. Complete both authenticator registrations for enterprise administrators. Validate local recovery as well as approved federation. Reissue credentials, permissions and workspace shares after review. Explicitly approve access to unmasked configuration.
- PostgreSQL 17 owns publication. The collector writes encrypted captures, table parts and metadata. One collector can publish. Separate services handle authorization, audit, retention, recovery and integrations. Use the role digests in `images.lock.json`, the matching charts or Compose bundle, and separate host and owner tool packages. Protect the independent verification root and recovery openers.
- The site must maintain a separate receipt record and an eligible recovery set. An authority mismatch, unavailable key, failed durable commit or exhausted audit reserve stops protected work. An older copy alone cannot restore access.

## Prepare the release

Build the UI and all packages from one immutable commit. Check the dependency report produced by `bash deploy/release/dependencies.sh` in the Linux build environment. Match tool names, role digests, lockfiles, client contract and chart versions. Check the image lock and all three tool archives against the independently approved SHA256SUMS for that build. The image workflow includes these files in the installed-tools artifact. A tagged release also lists its charts and deployment archives. Keep the owner package separate.

The recovery archive contains the offline verifier, alarm evaluator, inventory instructions, product guides, pilot procedures and release targets. Supply sealed site records and the site checklist independently. Follow the [offline kit instructions](../recovery/README.md). Check each profile on a clean replacement, including an independently verified permanent administrator and a second backup. A kit inventory by itself cannot demonstrate recoverability.

## Switch the installation

| Time | Responsible action |
|---|---|
| Before maintenance | Record the change owner, alternate approvers, supported versions, capacity evidence, current denials, rollback deadline and legal holds. Verify the last pre-cutover set independently. Confirm the conversion inventory and quarantine any history with uncertain provenance. Validate positive answers and denials against the approved record. |
| At maintenance start | Fence old readers, writers and integrations. Freeze the source, complete the signed conversion and retire old issuers, credentials and links. Switch database, registry, authority, key configuration, store, ingress, API and clients together. Leave conflicting versions closed. |
| Before the first business write | Authenticate the permanent administrator and a scoped reader. Verify the approved history, current answers, denied cases, audit receipts and the pre-write rollback point. Record first-write status independently. |
| On resumption | Admit one collector last. Confirm exclusive publication. Reapprove each destination separately and reconcile prior work. Verify a new offsite recovery set before closing maintenance. |
| Days 1 through 14 | Keep the prior source sealed and isolated. Preserve its dependent keys, holds and rollback evidence. |
| Day 15 or later | Review disposal separately with the owner. Require affirmative authority, evidence of a current eligible replacement and clearance for every retained dependency. Nothing is deleted on a timer. |

Before the first new business write, restore only the consistent pre-cutover set in isolation. Reconcile all changed issuers, credentials, trust, denials and audit. Only a protected compatible service can reopen. If a business write occurred or its status is uncertain, fence again. Reconcile explicitly or recover a consistent eligible set with an approved loss record. Keep the service closed if either route is uncertain.

See the [installation](../../docs/src/content/docs/rsim/deployment.md) and [incident procedures](../../docs/src/content/docs/rsim/recovery.md).
