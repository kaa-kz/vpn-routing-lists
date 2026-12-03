# SERVER_BLOCK 2.7.0 and STUN common package

Approved 2026-12-03: 1009 domain suffixes and seven unchanged IPv4 /32. SERVER_ALLOW is preserved at15771 entries; the client ru-blocked-cleaned list remains15767. Those sets have different purposes and are not interchangeable.

The immutable common archive is `canonical/install-kits/2.7.0/common.tar.gz`; its source files are also mirrored byte-for-byte under `scripts/` and `data/denylist/`. SHA256SUMS and MANIFEST.json in the same canonical directory refer to archive-root paths. Canonical SERVER_BLOCK parts and LATEST remain under `canonical/server-block/`.

Use the common README for preflight, backup, target-specific configuration, installation, status and rollback. Individual server access, interfaces, activation approvals, runtime state and credentials are deliberately excluded. Never apply the common/unbound release directly to a server. An individual bound release and pinned STUN policy are mandatory.

STUN uses only myip.addr.tools:3478/UDP and stun.l.google.com:19302/UDP. Updater1.1.2 has CPUQuota40%; expiry/recovery is independent. The approved first production configuration uses grace0; do not extend DNS TTL or configure stale grace implicitly. Templates/examples do not activate a server.

Client2.7.0 was built with the existing Go, ruleset and compact generators from the pinned previous client geosite. Only SERVER-BLOCKLIST changes; six other list files, DNS, manual routes and stable RAW URLs are preserved. `config/client-release-2.7.0.json` pins reproducible inputs and ten output hashes. Existing client-bundle-smoke verifies these without publishing. Old one-off publishing workflows are historical and must not be invoked: they contain fixed older versions and force-push publication. The2.7.0 branches are advanced by ordinary fast-forward commits.
