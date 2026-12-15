# Build Cirrus Drive for macOS

`Cirrus Drive.app` contains the AppKit account and Space picker and the replicated
File Provider extension at `Contents/PlugIns/CirrusFileProvider.appex`. Both link
the production `cirrus-account` archive and use the same App Group and separate
Keychain Access Group. The older `Application/build.sh` and
`FileProvider/build-module.sh` still build standalone developer artifacts; they
do not produce the Finder app.

## Developer build

Use a Mac with full Xcode (the project uses Swift 6), the repository's pinned
Rust toolchain and native macOS target, and access to the locked dependencies.
For signing, the local user needs an existing **Apple Development** identity
with its private key and two installed macOS development provisioning profiles:
one for the app identifier and one for the extension. Use profiles for the same
team that authorize the shared Keychain Access Group. If using a registered
`group.…` App Group instead of the default macOS team-prefixed group, configure
it for both identifiers as well. The build does not create profiles, sign in to
Xcode, install the app, or register a Finder domain.

```sh
DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer \
CIRRUS_BUILD_DIR=/absolute/approved/private/location/cirrus-dev-01 \
CIRRUS_TEAM_ID=ABCDE12345 \
CIRRUS_APP_PROFILE='Cirrus App Development' \
CIRRUS_PROVIDER_PROFILE='Cirrus Provider Development' \
sh macos/build-app.sh
```

The build directory must not exist yet. The script uses it for Cargo targets,
temporary files and Xcode derived data. The app is at
`DerivedData/Build/Products/Release/Cirrus Drive.app` inside that directory.
`Release` is an optimized build configuration, not a distribution signature;
set `CIRRUS_CONFIGURATION=Debug` for a debug build.

| Build setting (environment variable for the script) | Default |
| --- | --- |
| `CIRRUS_BUNDLE_ID` | `org.cirrusdrive.App`; the extension automatically appends `.FileProvider` |
| `CIRRUS_APP_GROUP` | `<team>.<bundle-id>.storage` |
| `CIRRUS_KEYCHAIN_GROUP` | `<team>.<bundle-id>.credentials`; override if your profiles use a different App ID prefix |
| `CIRRUS_DEFAULT_INSTANCE` | Blank; optionally prefill a non-secret HTTPS OpenCloud URL |
| `CIRRUS_SIGN_IDENTITY` | `Apple Development`; use a specific identity if selection is ambiguous |

If the team cannot provision the default bundle identifier, override it with
one the team owns before building. Keep the identifiers stable across builds
for the same installation. Changing them can break access to existing Finder
domains, container data, or credentials.

## Inspect without installing

Set `CIRRUS_SIGN=0` for a build-only artifact if signing credentials are not
available; the team ID still supplies the metadata namespace. An unsigned
inspection build is not suitable for protected storage or Finder registration.
For a developer-signed artifact, compare each target's plist and signed
entitlements with its profile. These commands neither open nor register the app:

```sh
app='/absolute/build/directory/DerivedData/Build/Products/Release/Cirrus Drive.app'
provider="$app/Contents/PlugIns/CirrusFileProvider.appex"
plutil -p "$app/Contents/Info.plist"
plutil -p "$provider/Contents/Info.plist"
codesign --display --entitlements - "$app"
codesign --display --entitlements - "$provider"
codesign --verify --deep --strict "$app"
"$app/Contents/MacOS/Cirrus Drive" --validate-bundle
```

`--validate-bundle` checks the host's embedded settings without starting the GUI
or using protected storage. When you are ready to install and validate separately,
open the signed app from Finder. No JSON configuration is needed: enter the
OpenCloud URL in the app if it was not prefilled. Browser sign-in and mounting
a Space are separate in-app actions.
