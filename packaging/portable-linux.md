# Cirrus Drive v0.1.0: Linux x86-64 per-user archive

This is an experimental client for disposable data. Keep independent backups;
local saves and retained copies do not guarantee that data reached OpenCloud.
See [release notes](CHANGELOG.md) and [Linux reference](linux-reference.md).
Those documents also link to material in the source checkout.

## Install

Use the archive and SHA-256 supplied through a channel you trust. Compare
before extracting:

```sh
sha256sum cirrus-drive-0.1.0-linux-x86_64.tar.gz
tar -xzf cirrus-drive-0.1.0-linux-x86_64.tar.gz
cd cirrus-drive-0.1.0-linux-x86_64
./install.sh
```

Run as your normal logged-in user. The installer targets the standard
`~/.local` and `~/.config/systemd/user` locations and requires Python 3.9+,
a working systemd user session, FUSE 3 (`fusermount3` and access to
`/dev/fuse`), a private `XDG_RUNTIME_DIR` and a kernel with `openat2`
(Linux 5.6 or newer). The binaries use host GNU/Linux libraries; consult
the release's actual glibc and runtime baseline. The installer checks that
the matching binaries can execute and that the service prerequisites are
present. The desktop additionally needs working Vulkan; browser sign-in
needs a desktop browser, portal and an unlocked Secret Service keyring.
Use a supported local filesystem for [State](linux-reference.md#local-storage).

`install.sh` stages files and leaves the resident stopped. For a first
install or a reinstall after uninstall, follow [Prepare State](#prepare-state)
to initialize or check retained State. After preparation succeeds, start
the matching systemd user resident explicitly:

```sh
"$HOME/.local/bin/cirrus-drive-setup" start
```

The start command confirms the resident is responding. On subsequent starts
with known compatible State, run `start` directly. The portable unit's
automatic-sync-off default is a separate setting from State preparation;
use the normal explicit sync commands when you intend to sync. The installer
does not enable login startup. You can delete the extracted archive after
staging succeeds; preparation and start use the installed files. Use the
desktop launcher or `"$HOME/.local/bin/cirrus-ui"` for the graphical client.
For the CLI:

```sh
"$HOME/.local/bin/cirrus-daemon" --status
"$HOME/.local/bin/cirrus-daemon" --connect https://cloud.example
```

## Update an owned standard or legacy user installation

1. Close the Cirrus window and programs using its mounts. Inspect the journal
   and preserve any unconfirmed edits you need. Use the **old** CLI to unmount
   each Space normally (`cirrus-daemon --unmount-space HTTPS_URL SPACE_ID`)
   and check that `--mounts` succeeds and lists no mounts. Resolve any
   recorded recovery with that same client before updating.
2. If you enabled the stock user unit at login, disable it first with
   `systemctl --user disable cirrus-drive.service`. Close any other sessions
   or manually launched Cirrus processes using this State. Keep Cirrus closed
   elsewhere throughout maintenance. If the old resident was launched by
   hand, stop it with its matching CLI before continuing.
3. Extract the new trusted archive and run `./install.sh --update`. This
   accepts verified source/portable installs in the standard layout,
   including legacy manifests whose daemon binary also serves as the
   resident. If the matching stock unit is running, the old CLI verifies the
   empty mount inventory and requests graceful shutdown. Busy or ambiguous
   service, mount and recovery conditions cause refusal. Changed files,
   custom units, package-manager installs and signed managed installs require
   their own maintenance procedures.
4. Follow [Prepare State](#prepare-state) with the installed setup command.
    After it reports success, run `"$HOME/.local/bin/cirrus-drive-setup" start`
    and remount the Spaces yourself. Staging a release does not start it,
    change the keyring, remount, or request sync.

On an artifact-write failure the installer attempts to restore the previous
recorded files. The old service may already have stopped and will stay stopped.
If it reports an incomplete or interrupted transaction, leave Cirrus stopped
and preserve `~/.local/share/cirrus-drive/portable-in-progress` and the work
directories it lists. Resolve the file set before retrying. If starting fails,
check `systemctl --user status cirrus-drive.service`: the staged files remain
on disk. There is no automatic binary rollback or State downgrade.

### Prepare State

Staging and uninstall never migrate State. The installed setup command
uses the recorded service executable to prepare the default Linux store at
`~/.local/state/cirrus-drive` for the login user, in the same private
`XDG_RUNTIME_DIR` as the systemd user manager. Preparation requires the
default `XDG_STATE_HOME` (unset or `~/.local/state`). The maintenance command can
initialize a missing store, accept the current schema, or upgrade recognized
schemas 17–19 to 20. It refuses unsupported or unrecognized databases.
A successful `--status` only checks the resident.

Before preparing, close Cirrus in other sessions and stop all other processes
using this State, including manually launched binaries and older writers that
ignore the new admission lock. Unmount every Cirrus mount normally. The setup
command verifies the installed files and shuts down a verified stock resident
gracefully if one is active and its mount inventory is empty. The runtime
and State guards cannot establish that all legacy writers are gone; only run
the command when you can confirm that and keep them stopped:

```sh
"$HOME/.local/bin/cirrus-drive-setup" prepare-state --legacy-writers-stopped
```

Preparation does not open the keyring or start the resident. If it fails or
is interrupted after staging, the installed files remain on disk and State
preparation is unconfirmed. Keep Cirrus stopped, preserve State, and resolve
the reported problem (such as an active owner, unsafe path, or unsupported
schema). For an unsupported schema, establish a supported upgrade path before
retrying. Do not restore an older database as rollback; it may omit recorded
changes. Retry the same installed command when the problem is resolved; no
archive is needed. A successful retry reports that State is prepared, and
`start` separately confirms that the resident is running.

Existing compatible credentials are reused after startup. If Cirrus reports
unsupported legacy sign-in fields or asks for authentication, use the normal
`--connect` flow for the same instance and account. If it refuses, preserve
the existing credentials and State and investigate before continuing.

## Uninstall

Close the UI and unmount first, as for an update. Disable the unit if you
enabled it separately. The installed command checks ownership and stops the
matching stock resident before removing the recorded files:

```sh
"$HOME/.local/bin/cirrus-drive-setup" uninstall
```

Uninstall preserves State, retained data and Secret Service credentials.
