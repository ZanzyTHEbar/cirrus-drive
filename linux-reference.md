# Linux reference

For installation, sign-in and normal maintenance, start with the [README](README.md).

## Filesystem behavior and limits

Prior testing covered Linux x86_64, one writer and two independent Space mounts, using small-file create/edit/save/rename/delete workflows and headless Vim 9.1 (`-Nu NONE -i NONE -es`). Explicit writable-offline edits, restart/reconnect, local CLI export, stale-mount recovery and opt-in budget/reserve refusals with clean-cache reclamation have bounded coverage. This does not qualify capacity, throughput, general application or GUI compatibility, read-only offline use, installation and upgrade, crash or hardware/power-loss durability, or concurrent server editing.

- Common operations include directory listing, on-demand regular-file reads, create, write, append, truncate, mkdir, unlink, empty rmdir and bounded rename/replacement. A file rename can upload the destination before deleting the source. Directory moves and handling of open files after unlink or replacement are partial. Cross-Space moves are not atomic.
- Mounts are private, `noexec`, `nosuid` and `nodev`. Files appear as `0600` and directories as `0700`; these are local presentation modes. Permission, ownership and timestamp changes, executable bits, symlinks, hard links, special files, extended attributes and POSIX record locking are unsupported, as are rename exchange and whiteout. Do not use the mount as a database, VM disk or substitute for a local POSIX filesystem.
- Refusal ceilings include 128 open files, 128 open directory handles and 16,384 tracked nodes per mount; remote listings are bounded by 16,383 entries and 2 MiB of encoded metadata. Each pin is a snapshot bounded by 4,096 entries, depth 128 and 1 GiB of content. Metadata, storage, identity and unresolved operations may cause smaller requests to fail. The ceilings are implementation limits, not tested capacities.

## Using retained data offline

Online mounts need authentication and network access for uncached data and remote checks. Saved metadata can be stale and an offline read fails if the needed bytes are missing. Pinning is explicit: browsing a Space or opening a file does not pin the whole Space, and pins are not continuously updated mirrors.

| Operation | Requirements and behavior |
| --- | --- |
| Resume an ordinary mount with `--mount-space` and an explicit mountpoint | Can use retained state if the initial connection for the Space listing is refused, or the host or network is unreachable. Requires readable, complete saved credentials with no interrupted refresh, prior activation of that exact Space and a retained root that matches the saved account identity. Ambiguous timeouts, TLS or HTTP errors, incomplete listings and a listing that omits the Space do not trigger fallback. The same mount can use the server again when connectivity and access checks succeed. |
| Mount read-only with `--mount-offline-space` | Exposes retained data without credentials or network. Requires the service's `--no-auto-sync` option. |
| Mount writable with `--mount-offline-writable-space` | Allows bounded local edits and namespace changes against the retained identity without checking the remote state. Needs saved parent/directory evidence and available original content, not just a remembered path. Cirrus refuses unavailable content, incomplete trees and unsafe replacements. |

Offline access does not turn off authenticated background sync for activated Spaces when automatic sync is enabled.

To stage a local file using only retained state:

```sh
cirrus-daemon --stage-file-offline-space https://cloud.example SPACE_ID /draft.txt /absolute/path/to/local-draft.txt
```

This needs a matching retained account, prior Space activation and saved directory evidence for the destination. It does not use credentials, contact the server or activate sync.

`cirrus-daemon --pins-space https://cloud.example SPACE_ID` reports local pin status. Append `--check-remote` to request an authenticated comparison and check stderr if it cannot complete. `available offline` can be based on local state alone.

## Recovering retained edits

Local write, flush and `fsync` success do not confirm upload or guarantee survival of power loss. While a save is still unsent, another save can replace the queued local version without changing its original remote base. Once upload starts, a newer save can appear locally while the earlier upload awaits confirmation. An uncertain upload may already have changed the server: another sync does not replay it, and later saves do not bypass it.

Use `--sync-status`, `--journal` or `--journal-space` to inspect pending, conflicting and uncertain operations. The journal commands read local state without syncing. Preserve and export retained versions before resolving a conflict or using `--acknowledge`. Acknowledgement does not merge versions, prove the server's bytes or authorize replay.

Use the selectors from the corresponding retained-data listings with `--export-staged`, `--export-retained` or `--export-pin-copy`; see `cirrus-daemon --help` for syntax. Pick a new absolute destination outside FUSE, in a user-owned directory that others cannot write. Missing or corrupt bytes can leave a partial export. An exported copy may be stale and cannot establish the server outcome.

## Local storage

State requires a local filesystem accepted by the coordination checks: ext2/3/4, XFS, Btrfs, tmpfs, F2FS or ZFS. This is an allowlist, not a tested durability matrix; tmpfs is volatile. Network and FUSE filesystems are unsupported. Private permissions do not isolate retained content from other processes running as you, administrators or anyone with access to the underlying disk.

Use `--storage-status` to inspect usage, `--storage-limits` to view admission controls and `--set-storage-limits BUDGET_BYTES RESERVE_BYTES` to set them. These opt-in controls do not impose a hard quota or fully bound database, temporary or retained-history growth. Automatic reclamation removes only persisted clean cache; staged edits, pins, recovery copies and charged orphan files remain. Keep exports and independent backups before explicitly removing retained data.

## Pin changes and offline directory replacement

Before unpinning, repinning or moving active pins, Cirrus durably protects the original ranges needed by affected retained edits and recovery versions, using verified local pin bytes. All eligible owners must agree on missing originals, including copies without stored hashes. Offline protection needs no credentials or network. If required bytes are missing, corrupt or conflicting, or space is insufficient, Cirrus leaves pins and the namespace intact. Clean cache and retained-copy exports do not provide this protection.

Replacing an exact empty remote directory offline can transform overlapping pins within entry, byte and metadata limits:

- Independently pinned source roots follow the move. Source ancestors retain their siblings; destination ancestors gain the fully captured subtree. Capture may combine agreeing verified fragments with complete saved directory proofs. Descendant directories, including empty ones, need captured metadata.
- New local creations with no conflicting history move separately, without becoming pinned. Each affected original pin becomes its own recovery copy, including displaced target pins.
- Cirrus refuses missing content, conflicting captures or unresolved overlapping moves. Pin captures exclude later dirty edits, and pending moves can show stale metadata. Check `--pins-space` and `--pin-copies` before explicitly removing a pin or recovery copy.
