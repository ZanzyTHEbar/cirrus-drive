# Changelog

## v0.1.0 — proposed, unreleased

- Initial Linux alpha for stock OpenCloud: sign in through the browser and mount multiple Spaces for one account. Browse and read files on demand, and stage small-file edits for automatic or manual sync.
- Use explicit offline mounts and pins for retained data. Inspect pending or uncertain edits in the local journal, export retained versions, and recover stale mounts from the CLI.
- Install matching Linux service, CLI and desktop binaries per user. If prompted on upgrade, use the new service binary to [prepare supported older state](README.md#prepare-existing-state) with all mounts and writers stopped.
- The [Arch recipe](packaging/arch/README.md) and [signed live policy/planner switching](packaging/linux-live-release.md) are experimental. macOS remains separate development work.

**Candidate change in the working tree:** The pending Linux DAV change pauses new background metadata and read-ahead requests for a mount after a directory `403 Forbidden`, and surfaces writable-open directory refusals as permission errors. Include this item in the published notes only if the selected artifacts contain the fix. Proxy and WAF behavior varies by deployment; this is not a compatibility guarantee.

Use disposable data and keep independent backups. Local save or `fsync` does not confirm upload, and concurrent remote edits can cause lost updates. See the [Linux scope and limits](README.md#experimental-filesystem-scope).
