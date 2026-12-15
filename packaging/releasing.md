# v0.1.0 maintainer handoff

**Proposed, unreleased.** The [user-facing notes](../CHANGELOG.md) describe the planned Linux alpha.

1. **Choose the source revision and build the three matching Linux binaries.** The v0.1.0 deliverable is a per-user Linux x86-64 archive. Decide explicitly whether the selected revision includes the pending Linux DAV fix. From that revision, use normal release-mode `cirrus-drive-service`, `cirrus-daemon` and `cirrus-ui` builds for `x86_64-unknown-linux-gnu`, with the pinned toolchain and lockfile, without fault injection.

   Run the archive builder from the selected source tree using trusted, finalized local inputs. It does not build, fetch or provision a signing key. It checks executable architecture and version, rejects lab-capable service/CLI binaries, and verifies the complete notice-file checksums. The output path must be new.

   ```sh
   python3 -B packaging/build-portable.py \
     --bin-dir /path/to/normal/release \
     --output cirrus-drive-0.1.0-linux-x86_64.tar.gz
   ```

   The command prints the archive SHA-256. The archive includes the user
   instructions, three binaries, installers and templates, release notes,
   Linux reference and notice bundle. Extract it into a clean directory and
   inspect those contents against the selected source and hashed binaries.
   See [the archive's installation instructions](portable-linux.md) for
    standard installs, verified artifact updates, installed State preparation
    with explicit writer confirmation, separate start and installed uninstall.
    Source, Arch and signed live packaging retain their existing entry points.

2. **Resolve notice and provenance gaps for the chosen artifact.** Ship `LICENSE`, `THIRD_PARTY_NOTICES.md` and the complete `LICENSES/` directory. The installer checks files against `LICENSES/SHA256SUMS`; that check does not establish that the dependency inventory is current. The lockfile and inventory digests in [`LICENSES/review.json`](../LICENSES/review.json) are stale. Verify [`LICENSES/inventory.json`](../LICENSES/inventory.json) against the selected revision, refresh it if needed, and complete the source review before updating the review record and bundle checksums.

   For binaries, record the exact artifact hashes, target, toolchain, features and native linkage. Resolve applicable redistribution obligations listed in the review manifest. The existing native record is historical only. The [notice checker](../scripts/check-third-party-notices.py) rejects historical evidence for `--complete` and `--packaging`; digest updates and review flags alone cannot qualify current binaries. See [license bundle maintenance](../LICENSES/README.md) for what the checks cover.

3. **Qualify the selected archive before tagging or publishing.** Record the real glibc baseline and other host runtime dependencies for the three exact binaries. Exercise the extracted archive in a representative disposable Linux x86-64 user session with systemd and FUSE, including first install, State preparation before start, a maintenance update with retry from the installed setup command, and uninstall with retained State and keyring intact. Decide separately whether the portable unit should ship with automatic sync off; the current archive template uses `--no-auto-sync`. Building the archive, comparing checksums and running an isolated file-staging check do not establish host compatibility, migration durability or redistribution eligibility. Update the changelog to match the selected revision and artifact, then deliberately tag that revision and publish the files and checksums together.
