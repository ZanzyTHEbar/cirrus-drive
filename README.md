# Cirrus Drive

Cirrus Drive is an early-alpha desktop client for stock OpenCloud. A per-user Linux service mounts Spaces through FUSE, reads files on demand, and stages edits locally for sync. Use the desktop window or `cirrus-daemon` CLI to control the service.

[Install on Linux](#build-and-install-linux) · [Connect and mount](#connect-and-mount) · [Upgrade or uninstall](#stop-uninstall-or-upgrade) · [Proposed v0.1.0 release notes](CHANGELOG.md)

## Experimental filesystem scope

The proposed v0.1.0 release targets Linux x86_64, one OpenCloud account, and a single writer. Multiple Spaces can be mounted at separate paths. The initial workflow is browsing, reading on demand, and creating, editing, renaming or deleting small regular files. Stock OpenCloud needs no custom backend or Reva fork.

> [!WARNING]
> Use disposable data and keep independent backups. Remote bytes may not be atomically bound to observed versions, and concurrent remote edits can cause lost updates during writes, deletes or renames. Local `fsync` does not confirm upload or guarantee survival of power loss. Pins and staged files are not backups.

See the [Linux reference](linux-reference.md#filesystem-behavior-and-limits) for supported operations, usage limits and the bounds of prior testing. No distribution, desktop environment or release package is qualified.

## Linux requirements

- Linux with FUSE 3 (`/dev/fuse` and `fusermount3`), a private `XDG_RUNTIME_DIR`, a user D-Bus session, and Linux 5.6 or newer with `openat2` available.
- A graphical session with a browser, desktop portal and an unlocked Secret Service keyring for sign-in. The desktop window also needs a working Vulkan implementation.
- Python 3 and systemd user services for the user-local install below. To build from source, use the toolchain pinned in [`rust-toolchain.toml`](rust-toolchain.toml) and the workspace's native build dependencies.
- A supported local filesystem for [state and retained content](linux-reference.md#local-storage). Network and FUSE filesystems cannot host Cirrus state.

Credentials are stored in Secret Service. Local state and file content under `~/.local/state/cirrus-drive` are not encrypted by Cirrus. Locking the keyring does not revoke access to that content. There is no account-removal workflow; uninstall leaves state and credentials in place.

## Build and install (Linux)

From a source checkout, build and install a matching release-mode service, CLI and UI as your normal user. If Cirrus is already installed, follow the [upgrade procedure](#stop-uninstall-or-upgrade) before installing.

```sh
cargo build --locked --workspace --release
CIRRUS_BIN_DIR="$PWD/target/release" ./packaging/install.sh
systemctl --user daemon-reload
systemctl --user start cirrus-drive.service
```

The installer puts binaries in `~/.local/bin` by default, installs a systemd user unit and desktop launcher, and includes the retained [license and notice bundle](THIRD_PARTY_NOTICES.md). Put `~/.local/bin` on `PATH` for the commands below. The installer refuses to overwrite an existing installation. It never starts or enables the service; use `systemctl --user enable cirrus-drive.service` if you want it to start automatically.

For a development build, omit `--release` and run `./packaging/install.sh` without `CIRRUS_BIN_DIR` (the default is `target/debug`). You can also run the matching `cirrus-drive-service` and `cirrus-ui` binaries directly from the build directory. Keep the service running while mounts are in use; the CLI does not start it.

## Connect and mount

```sh
cirrus-daemon --connect https://cloud.example
cirrus-daemon --spaces https://cloud.example
mkdir -m 700 "$HOME/my-space"
cirrus-daemon --mount-space https://cloud.example SPACE_ID "$HOME/my-space"
cirrus-daemon --mounts
```

Replace the URL and use the ID from `--spaces`. The mount directory must be empty, owned by you and set to mode `0700`. Omit the mountpoint to use a default directory under your home; Cirrus then needs a fresh authenticated Space listing with a unique, safe name. For a private CA, append `--ca-cert /path/to/ca.pem` to `--connect`.

You can also open Cirrus Drive from the desktop launcher or run `cirrus-ui`. Closing the window does not stop the service. For mount behavior when the server is unreachable, see [Using retained data offline](linux-reference.md#using-retained-data-offline).

## List and import files

List the Space root and stage a local file using the signed-in account:

```sh
cirrus-daemon --ls-space https://cloud.example SPACE_ID
cirrus-daemon --stage-file-space https://cloud.example SPACE_ID /draft.txt /absolute/path/to/local-draft.txt
```

Omitting the listing path lists the root. The import takes the destination path inside the Space first, then the absolute path to a regular local source file. It stages the whole file; success does not confirm an upload.

See the [Linux reference](linux-reference.md#using-retained-data-offline) for offline imports, mounts and pin status.

## Sync, status and recovery

```sh
cirrus-daemon --status
cirrus-daemon --sync-status https://cloud.example SPACE_ID
cirrus-daemon --sync-space https://cloud.example SPACE_ID
cirrus-daemon --journal https://cloud.example
cirrus-daemon --unmount-space https://cloud.example SPACE_ID
```

A successful online mount activates the Space for automatic write-back. `--sync-space` targets one Space; `--sync HTTPS_URL` is account-wide. To read the journal for a single Space, use `--journal-space HTTPS_URL SPACE_ID`. Start `cirrus-drive-service --no-auto-sync` to turn off automatic sync and keep explicit sync available.

- **Pending, conflicting or uncertain edits:** Check `--sync-status` and `--journal` before repeating a change. An uncertain request may already have changed the server. Preserve and [export retained versions](linux-reference.md#recovering-retained-edits) before resolving a conflict or using `--acknowledge`. Acknowledgement does not merge files or confirm what is on the server.
- **Stale mount after a crash:** Restart the service and run `cirrus-daemon --recover-mount /absolute/path/to/mountpoint` for each recorded mount before remounting. Recovery checks ownership and leaves the directory in place.

Keep local state and keyring entries while investigating. See `cirrus-daemon --help` for command syntax and the [Linux reference](linux-reference.md#local-storage) for storage controls.

## Stop, uninstall or upgrade

1. Close files and applications using the mounts, and change any terminal's working directory to a location outside the mounts.
2. Unmount each Space in the Cirrus UI or with `cirrus-daemon --unmount-space HTTPS_URL SPACE_ID`. Use the installed client that matches the running service, including when preparing to upgrade.
3. Run `cirrus-daemon --mounts` and verify that it succeeds and lists no mounts. Then stop the service with `systemctl --user stop cirrus-drive.service` (or `cirrus-daemon --stop` if you started it in a terminal).

Prefer Cirrus's own unmount command. If an idle mount was already removed with a strict `fusermount3 -u`, use `cirrus-daemon --recover-mount MOUNTPOINT` before remounting, or use `cirrus-daemon --stop` to retire it during normal shutdown. If recovery reports another mount at that path or ambiguous ownership, pause the uninstall or upgrade and inspect the mount. Do not remove the owner record or force-detach a mount to bypass the error.

**Uninstall:** After shutdown, disable the service if you enabled it (`systemctl --user disable cirrus-drive.service`). Run `./packaging/uninstall.sh`, then `systemctl --user daemon-reload`. The script removes recorded installation files and preserves state and credentials. Use the same `PREFIX` if you installed to a custom one. If you installed with a package manager, remove it with that manager instead.

**Upgrade:** Before stopping the old service, preserve or export anything you need, especially unconfirmed edits. Uninstall the user-local artifacts, then install matching new binaries from the new checkout and reload the user units. For a package-managed install, use that package manager to upgrade after shutdown. If the new service reports that offline state requires maintenance, follow the steps below before continuing. Start the new service and remount your Spaces after any required preparation succeeds.

### Prepare existing state

The Linux preparation command upgrades recognized offline database schemas 17–19 to 20 in place, preserving the existing database and staged objects. It refuses unrecognized databases and unsupported schema versions. Space operations take an explicit ID; older disposable sign-ins with saved Space-selection fields are also unsupported and are not converted by this command.

1. Make sure all Cirrus mounts are unmounted and all services and other programs using that state directory are stopped. Older binaries may ignore the maintenance lock, so the command cannot enforce this prerequisite on its own.
2. Run the **new** service binary as the same user, with the normal `XDG_RUNTIME_DIR`:

   ```sh
   cirrus-drive-service --prepare-state --legacy-writers-stopped
   ```

3. If it succeeds, start the new service. If it refuses the state or fails, leave the service stopped and preserve the state for investigation.

For a binary rollback, use the same stop/unmount/install procedure and only a previous matching set known to read and write the **current** state. There is no schema downgrade. Restoring an older database as a rollback would omit changes recorded after that copy was made.

## Experimental options

- [Linux offline mounts and pins](linux-reference.md#using-retained-data-offline).
- [Arch package recipe](packaging/arch/README.md) for locally built binaries.
- [Signed live updates](packaging/linux-live-release.md) for an opt-in, user-managed Linux install. Compatible signed bundles can switch automatic-sync scheduling and the staged-read planner without remounting. The running service, FUSE transport and operation executor stay in place; replacing them requires maintenance, including the release-directory steps in that guide. Live rollback changes the selected policy/planner and does not change account state or roll back remote operations.

## macOS development

The [macOS sources](macos/) are separate from the proposed Linux release. Build targets and standalone worker checks do not establish installed Finder, Keychain or Spotlight integration. The Linux installer and maintenance instructions do not apply to macOS.

## Release preparation

See the [maintainer handoff](packaging/releasing.md) for the proposed artifact and open publication work.

## Contributing and license

See [CONTRIBUTING.md](CONTRIBUTING.md). Cirrus Drive is licensed under [Apache License 2.0](LICENSE); dependencies have their own licenses. See the [third-party notices](THIRD_PARTY_NOTICES.md), including Rune and font notices.

