#!/usr/bin/env python3
"""Build a Linux x86-64 per-user archive from trusted, matching local inputs."""

import argparse
import io
from pathlib import Path
import subprocess
import sys
import tarfile

import manage
from portable import BINARIES, VERSION, check_binaries


def build(bindir, output):
    bindir = bindir.resolve(strict=True)
    if not output.name.endswith(".tar.gz"):
        raise ValueError("output must end in .tar.gz")
    notices = manage.notice_bundle()
    bundle = manage.ROOT / "LICENSES"
    entries = list(bundle.rglob("*"))
    if bundle.is_symlink() or any(path.is_symlink() for path in entries):
        raise ValueError("the notice tree must not contain symlinks")
    bundle_files = {"LICENSES/" + path.relative_to(bundle).as_posix() for path in entries if path.is_file()}
    if bundle_files != {name for name in notices if name.startswith("LICENSES/")}:
        raise ValueError("LICENSES/SHA256SUMS does not cover the complete LICENSES tree")
    check_binaries(bindir)
    prefix = f"cirrus-drive-{VERSION}-linux-x86_64"
    with output.open("xb") as file:
        try:
            with tarfile.open(fileobj=file, mode="w:gz") as archive:
                def add(name, data, mode=0o644):
                    member = tarfile.TarInfo(f"{prefix}/{name}")
                    member.mode = mode
                    member.size = len(data)
                    archive.addfile(member, io.BytesIO(data))

                for name in BINARIES.values():
                    add(f"bin/{name}", (bindir / name).read_bytes(), 0o755)
                for name in ("manage.py", "portable.py", "portable-setup.sh", "cirrus-drive.service", "cirrus-drive.desktop"):
                    add(f"packaging/{name}", (manage.HERE / name).read_bytes())
                add("install.sh", (manage.HERE / "portable-install.sh").read_bytes(), 0o755)
                add("INSTALL.md", (manage.HERE / "portable-linux.md").read_bytes())
                for name in ("CHANGELOG.md", "linux-reference.md"):
                    add(name, (manage.ROOT / name).read_bytes())
                for name, data in notices.items():
                    add(name, data)
            file.flush()
        except BaseException:
            output.unlink()
            raise
    print(f"{manage.file_digest(output)}  {output}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bin-dir", required=True, type=Path, help="directory with the three matching normal prebuilt binaries")
    parser.add_argument("--output", required=True, type=Path, help="new .tar.gz file")
    args = parser.parse_args()
    try:
        build(args.bin_dir, args.output)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"cirrus archive: {error}", file=sys.stderr)
        raise SystemExit(1)
