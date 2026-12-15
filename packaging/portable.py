#!/usr/bin/env python3
"""Lifecycle for the standard Linux x86-64 per-user archive."""

import argparse
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import platform
import pwd
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import manage

VERSION = "0.1.0"
UNIT = "cirrus-drive.service"
BINARIES = {
    "daemon": "cirrus-daemon",
    "service_binary": "cirrus-drive-service",
    "ui": "cirrus-ui",
}


def checked(command, timeout=15, **options):
    result = subprocess.run(command, capture_output=True, encoding="utf-8", timeout=timeout, **options)
    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip() or f"exit {result.returncode}"
        raise ValueError(f"{' '.join(map(str, command))}: {detail}")
    return result.stdout


def check_binaries(directory):
    for role, name in BINARIES.items():
        path = directory / name
        if not stat.S_ISREG(path.lstat().st_mode) or not os.access(path, os.X_OK):
            raise ValueError(f"expected a regular executable: {path}")
        with path.open("rb") as binary:
            header = binary.read(20)
        if (header[:7] != b"\x7fELF\x02\x01\x01" or header[16:18] not in (b"\x02\0", b"\x03\0")
                or header[18:20] != b"\x3e\0"):
            raise ValueError(f"expected a Linux x86-64 ELF executable: {path}")
        if checked([path, "--version"]).strip() != f"{name} {VERSION}":
            raise ValueError(f"expected matching {VERSION} executable: {path}")
        if role != "ui":
            probe = subprocess.run([path, "--lab-capabilities"], capture_output=True, timeout=10)
            if probe.returncode != 2:
                raise ValueError(f"refusing fault-injection or incompatible executable: {path}")


def systemctl(*args, timeout=15):
    return checked(["systemctl", "--user", *args], timeout)


def safe_ancestors(path):
    for parent in reversed(path.parents):
        try:
            info = parent.lstat()
        except FileNotFoundError:
            continue
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid not in (0, os.geteuid())
                or info.st_mode & 0o022):
            raise ValueError(f"unsafe installation directory: {parent}")


def layout():
    home, prefix, dest, physical, targets, manifest = manage.locations()
    if (platform.system() != "Linux" or platform.machine() != "x86_64" or os.geteuid() == 0
            or home != Path(pwd.getpwuid(os.geteuid()).pw_dir)
            or prefix != home / ".local" or dest
            or os.environ.get("XDG_CONFIG_HOME", str(home / ".config")) != str(home / ".config")):
        raise ValueError("use a normal Linux x86-64 login with standard HOME, ~/.local and ~/.config; no sudo or DESTDIR")
    extra = {key: prefix / relative for key, relative in {
        "portable_setup": "bin/cirrus-drive-setup",
        "portable_code": "libexec/cirrus-drive/portable.py",
        "portable_common": "libexec/cirrus-drive/manage.py",
    }.items()}
    release_root, _ = manage.release_locations(prefix, physical)
    if os.path.lexists(release_root):
        raise ValueError(f"signed managed installation or preserved release store: {release_root}")
    for path in [*targets.values(), *extra.values(), manifest, release_root]:
        safe_ancestors(path)
    return home, prefix, physical, targets, extra, manifest


def session(home):
    if not shutil.which("systemctl"):
        raise ValueError("systemctl is required")
    runtime = manage.absolute("XDG_RUNTIME_DIR", os.environ.get("XDG_RUNTIME_DIR"))
    safe_ancestors(runtime)
    info = runtime.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("a private XDG_RUNTIME_DIR owned by you is required")
    environment = dict(line.split("=", 1) for line in systemctl("show-environment").splitlines() if "=" in line)
    environment.setdefault("XDG_RUNTIME_DIR", f"/run/user/{os.geteuid()}")
    for key, expected in (("HOME", home), ("XDG_RUNTIME_DIR", runtime), ("XDG_CONFIG_HOME", home / ".config")):
        if key in environment and environment[key] != str(expected):
            raise ValueError(f"systemd user manager has a different {key}")
    return runtime, environment


def check_prerequisites(cli, environment):
    checked([cli, "--check-runtime"])
    fuse = Path("/dev/fuse")
    if not fuse.exists() or not stat.S_ISCHR(fuse.stat().st_mode) or not os.access(fuse, os.R_OK | os.W_OK):
        raise ValueError("FUSE 3 requires access to /dev/fuse")
    if not shutil.which("fusermount3", path=environment.get("PATH", os.defpath)):
        raise ValueError("FUSE 3 requires fusermount3 on the systemd user manager's PATH")


def unit_status(path, *, owned, waiting=False):
    # A filtered list-unit-files can exit 1 when the unit is absent.
    rows = [row.split() for row in systemctl("list-unit-files", "--no-legend", "--no-pager").splitlines()]
    rows = [row for row in rows if row and row[0] == UNIT]
    if rows and (not owned or len(rows) != 1 or rows[0][:2] != [UNIT, "disabled"]):
        raise ValueError(f"unexpected or enabled {UNIT}: {rows}; remove a foreign unit or disable your owned unit first")
    if not rows:
        loaded = systemctl("list-units", "--all", "--full", "--plain", "--no-legend", "--no-pager")
        if not any(row.split()[:1] == [UNIT] for row in loaded.splitlines()):
            return "inactive", 0
    fields = ("FragmentPath", "DropInPaths", "ActiveState", "MainPID", "ControlPID")
    properties = dict(line.split("=", 1) for line in systemctl(
        "show", f"--property={','.join(fields)}", UNIT).splitlines() if "=" in line)
    state = properties.get("ActiveState")
    transitional = waiting and state in ("activating", "deactivating")
    if (not owned or properties.get("FragmentPath") != str(path)
            or properties.get("DropInPaths") != ""
            or (not transitional and properties.get("ControlPID") != "0")
            or not properties.get("MainPID", "").isdigit()
            or (not transitional and state not in ("active", "inactive", "failed"))):
        raise ValueError(f"cannot verify stock user unit {UNIT}: {properties}")
    return state, int(properties["MainPID"])


def check_foreign_install():
    paths = {Path(directory) / name for directory in ("/usr/bin", "/usr/local/bin") for name in BINARIES.values()}
    paths.update(Path(directory) / UNIT for directory in (
        "/usr/lib/systemd/user", "/usr/local/lib/systemd/user", "/etc/systemd/user",
    ))
    for path in sorted(paths):
        if os.path.lexists(path):
            raise ValueError(f"other Cirrus installation exists at {path}; use its own installer or package manager")


def check_no_mounts(runtime):
    if any(path.name.startswith("cirrus-drive.mount") for path in runtime.iterdir()):
        raise ValueError("mount or recovery record exists; unmount normally or resolve recovery first")
    with open("/proc/self/mountinfo", "rb") as mounts:
        for line in mounts:
            _, _, filesystem = line.partition(b" - ")
            if not filesystem:
                raise ValueError("cannot verify mount table")
            if filesystem.split()[:1] == [b"fuse.cirrus-drive"]:
                raise ValueError("Cirrus FUSE mount is present; unmount normally first")


def verify_resident(runtime, executable, pid):
    if pid <= 0 or not os.path.samestat(executable.stat(), Path(f"/proc/{pid}/exe").stat()):
        raise ValueError("running resident executable is not the recorded installation")
    endpoint = runtime / "cirrus-drive.sock"
    info = endpoint.lstat()
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.geteuid():
        raise ValueError("runtime endpoint is not a user-owned socket")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
        peer.settimeout(2)
        peer.connect(str(endpoint))
        credentials = peer.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
        actual_pid, actual_uid, _ = struct.unpack("3i", credentials)
    if actual_pid != pid or actual_uid != os.geteuid():
        raise ValueError("runtime endpoint and systemd service belong to different processes")


def stop_owned(runtime, targets, *, owned):
    unit = targets["service"]
    endpoint = runtime / "cirrus-drive.sock"
    state, pid = unit_status(unit, owned=owned)
    if state == "active":
        cli = targets["daemon"]
        verify_resident(runtime, targets.get("service_binary", cli), pid)
        inventory = subprocess.run([cli, "--mounts"], capture_output=True, encoding="utf-8", timeout=20)
        if inventory.returncode or inventory.stderr:
            raise ValueError("cannot verify mount inventory with the installed client")
        manage.verify_mount_inventory(inventory.stdout)
        if inventory.stdout:
            raise ValueError("unmount every Space with the installed client before continuing")
        check_no_mounts(runtime)
        checked([cli, "--stop"], timeout=40)
        for _ in range(20):
            state, pid = unit_status(unit, owned=True, waiting=True)
            if state == "inactive" and not pid and not os.path.lexists(endpoint):
                break
            time.sleep(0.25)
        else:
            raise ValueError("old service shutdown not confirmed; inspect systemctl --user status")
        print("previous resident stopped", flush=True)
    elif pid or os.path.lexists(endpoint):
        raise ValueError("a Cirrus runtime endpoint or process exists outside the verified active user unit")
    check_no_mounts(runtime)


@contextmanager
def locked_install(manifest):
    manifest.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(manifest.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        marker = manifest.parent / "portable-in-progress"
        if os.path.lexists(marker):
            raise ValueError(f"an interrupted artifact change requires review: {marker}")
        yield marker
    finally:
        os.close(fd)


@contextmanager
def stage_files(changes):
    directories = {}
    staged = {}
    try:
        for path, replacement in changes.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            if path.parent not in directories:
                directories[path.parent] = Path(tempfile.mkdtemp(prefix=".cirrus-setup-", dir=path.parent))
            directory = directories[path.parent]
            old, new = directory / f"{path.name}.old", directory / f"{path.name}.new"
            if replacement is not None:
                manage.create(new, *replacement)
            staged[path] = old, new
        yield staged
    finally:
        for directory in directories.values():
            if any(path.name.endswith(".old") for path in directory.iterdir()):
                continue
            shutil.rmtree(directory)


def publish(staged, previous, marker):
    """Keep the original inodes until all replacements are published."""
    verified = {}
    for path in staged:
        if path in previous:
            verified[path] = path.lstat()
            if not manage.regular(path) or manage.file_digest(path) != previous[path]:
                raise ValueError(f"installed file changed during preflight: {path}")
        elif os.path.lexists(path):
            raise ValueError(f"unmanaged file appeared during preflight: {path}")
    manage.create(marker, "".join(f"{path}\t{old}\t{new}\n" for path, (old, new) in staged.items()).encode(), 0o600)
    changed = {}
    try:
        for path, (old, new) in staged.items():
            changed[path] = None
            if path in previous:
                before, current = verified[path], path.lstat()
                if (not os.path.samestat(before, current) or before.st_ctime_ns != current.st_ctime_ns):
                    raise ValueError(f"installed file changed during publication: {path}")
                os.rename(path, old)
            if new.exists():
                changed[path] = new.stat()
                os.link(new, path)
                new.unlink()
            manage.sync_directory(old.parent)
            manage.sync_directory(path.parent)
    except BaseException:
        errors = []
        for path, identity in changed.items():
            old, _ = staged[path]
            try:
                if identity is not None and os.path.lexists(path) and os.path.samestat(identity, path.lstat()):
                    path.unlink()
                if old.exists():
                    os.link(old, path)
                    old.unlink()
                manage.sync_directory(old.parent)
                manage.sync_directory(path.parent)
            except OSError as error:
                errors.append(str(error))
        if errors:
            print(f"artifact restoration incomplete; preserve {marker} and its listed work directories: {'; '.join(errors)}",
                  file=sys.stderr)
        else:
            marker.unlink()
            print("previous on-disk artifacts restored; no service start requested", file=sys.stderr)
        raise
    # From here the new manifest and artifacts are in place. A cleanup error
    # must leave the marker rather than claim a rollback or a successful retry.
    for old, _ in staged.values():
        try:
            old.unlink(missing_ok=True)
        except OSError as error:
            raise ValueError(f"new on-disk artifact set committed; cleanup incomplete, preserve {marker}: {error}") from error
    try:
        marker.unlink()
        manage.sync_directory(marker.parent)
    except OSError as error:
        raise ValueError(f"new on-disk artifact set committed; transaction marker cleanup not confirmed: {error}") from error


def install(update):
    home, prefix, physical, targets, extra, manifest = layout()
    runtime, environment = session(home)
    check_foreign_install()
    with locked_install(manifest) as marker:
        if update != os.path.lexists(manifest):
            raise ValueError("use install.sh --update for an owned install; plain install requires an empty layout")
        old_targets = targets.copy()
        previous = {}
        if update:
            record = manage.installed_record(prefix, physical, old_targets, manifest, extra=extra, signed=False)
            previous = {path: record[key] for key, path in old_targets.items()}
            previous[manifest] = manage.file_digest(manifest)

        bindir = HERE.parent / "bin"
        check_binaries(bindir)
        check_prerequisites(bindir / BINARIES["daemon"], environment)
        notices = manage.notice_bundle()
        targets.update(manage.notice_targets(prefix, physical, notices), **extra)
        contents = {key: ((bindir / name).read_bytes(), 0o755) for key, name in BINARIES.items()}
        daemon = str(targets["daemon"])
        rendered = manage.render_templates(prefix, f'{targets["service_binary"]} --no-auto-sync', daemon)
        contents.update({key: (data, 0o644) for key, data in rendered.items()})
        contents.update({"notice:" + name: (data, 0o644) for name, data in notices.items()})
        contents.update(portable_setup=((HERE / "portable-setup.sh").read_bytes(), 0o755),
                        portable_code=((HERE / "portable.py").read_bytes(), 0o644),
                        portable_common=((HERE / "manage.py").read_bytes(), 0o644))
        changes = {path: None for path in previous if path != manifest}
        changes.update({path: contents[key] for key, path in targets.items()})
        record = {key: manage.digest(contents[key][0]) for key in targets}
        changes[manifest] = ((json.dumps(record, sort_keys=True) + "\n").encode(), 0o600)
        for path in changes:
            safe_ancestors(path)
            if path not in previous and os.path.lexists(path):
                raise ValueError(f"unmanaged installation target exists: {path}")
        print("Staging verified files before any service shutdown.", flush=True)
        with stage_files(changes) as staged:
            stop_owned(runtime, old_targets, owned=update)
            publish(staged, previous, marker)
    print(f"Cirrus Drive {VERSION} staged on disk; service stopped. No State preparation or account operation run.")
    print(f"Before first start, confirm all Cirrus writers are stopped and run "
          f"{extra['portable_setup']} prepare-state --legacy-writers-stopped.")


def prepare_state(home, runtime, environment, targets, record, setup):
    state_home = home / ".local/state"
    state_root = state_home / "cirrus-drive"
    try:
        check_foreign_install()
        for source in (os.environ, environment):
            if source.get("XDG_STATE_HOME") not in (None, "", str(state_home)):
                raise ValueError(f"portable preparation requires the default State directory: {state_root}")
        checked([targets["daemon"], "--check-runtime"])
        systemctl("daemon-reload")
        stop_owned(runtime, targets, owned=True)
    except (OSError, ValueError, subprocess.SubprocessError):
        print("Installed artifacts remain on disk. State preparation did not run; shutdown may not be confirmed.",
              file=sys.stderr)
        raise

    service = targets["service_binary"]
    try:
        # Pin the recorded executable through exec, even if its pathname changes.
        fd = os.open(service, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            executable = Path(f"/proc/self/fd/{fd}")
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or info.st_nlink != 1 or manage.file_digest(executable) != record["service_binary"]):
                raise ValueError(f"installed service no longer matches the manifest: {service}")
            # State resolves through the effective user's system home. Leave
            # admission, compatibility and any migration to the service.
            checked([service, "--prepare-state", "--legacy-writers-stopped"], timeout=None,
                    executable=executable, pass_fds=(fd,),
                    env={"HOME": str(home), "XDG_RUNTIME_DIR": str(runtime)})
        finally:
            os.close(fd)
    except (OSError, ValueError, subprocess.SubprocessError, KeyboardInterrupt):
        print(f"Installed artifacts remain on disk. State preparation at {state_root} was not confirmed. "
              "Shutdown was verified before preparation; no service start was requested. "
              f"Preserve State, resolve the error and retry {setup} prepare-state --legacy-writers-stopped.",
              file=sys.stderr)
        raise
    print(f"State prepared at {state_root} using the installed Cirrus Drive {VERSION}; service stopped.")
    print(f"Start explicitly with {setup} start (automatic sync stays off).")


def lifecycle(command):
    home, prefix, physical, targets, extra, manifest = layout()
    runtime, environment = session(home)
    with locked_install(manifest) as marker:
        record = manage.installed_record(prefix, physical, targets, manifest, extra=extra, signed=False)
        if not {"portable_setup", "service_binary"} <= record.keys():
            raise ValueError("installed lifecycle command requires a portable installation")
        for path in targets.values():
            safe_ancestors(path)
        if command == "uninstall":
            previous = {path: record[key] for key, path in targets.items()}
            previous[manifest] = manage.file_digest(manifest)
            with stage_files(dict.fromkeys(previous)) as staged:
                stop_owned(runtime, targets, owned=True)
                publish(staged, previous, marker)
            print("owned artifacts removed; State and keyring preserved", flush=True)
            systemctl("daemon-reload")
            return

        if command == "prepare-state":
            prepare_state(home, runtime, environment, targets, record, extra["portable_setup"])
            return

        try:
            check_foreign_install()
            check_prerequisites(targets["daemon"], environment)
            systemctl("daemon-reload")
            state, pid = unit_status(targets["service"], owned=True)
            if state == "active":
                verify_resident(runtime, targets["service_binary"], pid)
            else:
                stop_owned(runtime, targets, owned=True)
                systemctl("start", UNIT, timeout=30)
                for _ in range(20):
                    state, pid = unit_status(targets["service"], owned=True, waiting=True)
                    if state == "active" and pid:
                        try:
                            verify_resident(runtime, targets["service_binary"], pid)
                        except (ConnectionRefusedError, FileNotFoundError):
                            pass
                        else:
                            break
                    time.sleep(0.25)
                else:
                    raise ValueError("resident did not become ready")
            status = checked([targets["daemon"], "--status"]).strip()
        except (OSError, ValueError, subprocess.SubprocessError):
            print(f"installed {VERSION} remains on disk; running service not confirmed. Inspect systemctl --user status {UNIT}.",
                  file=sys.stderr)
            raise
        print(f"running installed Cirrus Drive {VERSION} (PID {pid}): {status}; automatic sync off")


def main():
    entry, *args = sys.argv[1:] or [""]
    if entry == "archive" and HERE.name == "packaging":
        parser = argparse.ArgumentParser(prog="install.sh", description="Stage Cirrus Drive for the current Linux user.")
        parser.add_argument("--update", action="store_true", help="replace a verified standard or legacy user install")
        install(parser.parse_args(args).update)
    elif entry == "installed" and HERE.name == "cirrus-drive":
        parser = argparse.ArgumentParser(prog="cirrus-drive-setup", allow_abbrev=False,
                                         description="Manage the installed per-user Cirrus Drive.")
        parser.add_argument("command", choices=("prepare-state", "start", "uninstall"))
        parser.add_argument("--legacy-writers-stopped", action="store_true",
                            help="confirm all older writers are stopped and their mounts are unmounted")
        options = parser.parse_args(args)
        if options.command == "prepare-state" and not options.legacy_writers_stopped:
            parser.error("prepare-state requires explicit --legacy-writers-stopped confirmation")
        if options.command != "prepare-state" and options.legacy_writers_stopped:
            parser.error("--legacy-writers-stopped is only for prepare-state")
        lifecycle(options.command)
    else:
        raise ValueError("use the archive's install.sh or the installed cirrus-drive-setup")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"cirrus setup: {error}", file=sys.stderr)
        raise SystemExit(1)
    except KeyboardInterrupt:
        raise SystemExit(130)
