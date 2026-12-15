#!/bin/sh
# Build and inspect a local product; never run or install it.
set -eu

fail() { printf '%s\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = Darwin ] || fail "Cirrus Drive requires macOS and Xcode."
: "${CIRRUS_BUILD_DIR:?set an absolute, new build directory under an authorized location}"
: "${CIRRUS_TEAM_ID:?set the 10-character Apple Developer Team ID}"
case "$CIRRUS_BUILD_DIR" in /*) ;; *) fail "CIRRUS_BUILD_DIR must be absolute." ;; esac
case "$CIRRUS_TEAM_ID" in *[!A-Z0-9]*) fail "Invalid CIRRUS_TEAM_ID." ;; esac
[ "${#CIRRUS_TEAM_ID}" = 10 ] || fail "Invalid CIRRUS_TEAM_ID."

case "$(uname -m)" in
    arm64) arch=arm64; rust_target=aarch64-apple-darwin ;;
    x86_64) arch=x86_64; rust_target=x86_64-apple-darwin ;;
    *) fail "Unsupported Mac architecture." ;;
esac

configuration=${CIRRUS_CONFIGURATION:-Release}
case "$configuration" in Debug|Release) ;; *) fail "Use Debug or Release." ;; esac
sign=${CIRRUS_SIGN:-1}
case "$sign" in
    1)
        : "${CIRRUS_APP_PROFILE:?set the installed app development profile name}"
        : "${CIRRUS_PROVIDER_PROFILE:?set the installed extension development profile name}"
        signing=YES
        ;;
    0) signing=NO ;;
    *) fail "CIRRUS_SIGN must be 1 (developer signing) or 0 (build only)." ;;
esac

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
bundle_id=${CIRRUS_BUNDLE_ID:-org.cirrusdrive.App}
app_group=${CIRRUS_APP_GROUP:-"$CIRRUS_TEAM_ID.$bundle_id.storage"}
keychain_group=${CIRRUS_KEYCHAIN_GROUP:-"$CIRRUS_TEAM_ID.$bundle_id.credentials"}
for identifier in "$bundle_id" "$app_group" "$keychain_group"; do
    case "$identifier" in
        *[!a-zA-Z0-9.-]*|.*|*..*|*.) fail "Use literal bundle and group identifiers." ;;
    esac
done
[ "$app_group" != "$keychain_group" ] || fail "Use separate App Group and Keychain Group identifiers."

umask 077
mkdir "$CIRRUS_BUILD_DIR" || fail "Build directory must be new, with an existing authorized parent."
mkdir "$CIRRUS_BUILD_DIR/tmp"
export TMPDIR="$CIRRUS_BUILD_DIR/tmp"
export CARGO_TARGET_DIR="$CIRRUS_BUILD_DIR/cargo"
export MACOSX_DEPLOYMENT_TARGET=14.0

cd "$here/.."
cargo build --locked --release -p cirrus-account --target "$rust_target"
archive="$CARGO_TARGET_DIR/$rust_target/release/libcirrus_account.a"
[ -f "$archive" ] || fail "Missing production archive: $archive"

/usr/bin/xcodebuild build -project "$here/CirrusDrive.xcodeproj" -scheme CirrusDrive \
    -configuration "$configuration" -destination 'generic/platform=macOS' \
    -derivedDataPath "$CIRRUS_BUILD_DIR/DerivedData" \
    "ARCHS=$arch" "ONLY_ACTIVE_ARCH=NO" "MACOSX_DEPLOYMENT_TARGET=$MACOSX_DEPLOYMENT_TARGET" \
    "DEVELOPMENT_TEAM=$CIRRUS_TEAM_ID" "CIRRUS_BUNDLE_ID=$bundle_id" \
    "CIRRUS_APP_GROUP=$app_group" "CIRRUS_KEYCHAIN_GROUP=$keychain_group" \
    "CIRRUS_DEFAULT_INSTANCE=${CIRRUS_DEFAULT_INSTANCE:-}" \
    "CIRRUS_ACCOUNT_ARCHIVE=$archive" \
    "CODE_SIGNING_ALLOWED=$signing" "CODE_SIGNING_REQUIRED=$signing" \
    "CODE_SIGN_IDENTITY=${CIRRUS_SIGN_IDENTITY:-Apple Development}" \
    "CIRRUS_APP_PROFILE=${CIRRUS_APP_PROFILE:-}" \
    "CIRRUS_PROVIDER_PROFILE=${CIRRUS_PROVIDER_PROFILE:-}"

app="$CIRRUS_BUILD_DIR/DerivedData/Build/Products/$configuration/Cirrus Drive.app"
provider="$app/Contents/PlugIns/CirrusFileProvider.appex"
[ -x "$app/Contents/MacOS/Cirrus Drive" ] || fail "Missing application executable."
[ -x "$provider/Contents/MacOS/CirrusFileProvider" ] || fail "Missing embedded extension executable."
/usr/bin/plutil -lint -- "$app/Contents/Info.plist" "$provider/Contents/Info.plist"
if [ "$sign" = 1 ]; then
    /usr/bin/codesign --verify --deep --strict "$app"
    printf 'Developer-signed build: %s\n' "$app"
else
    printf 'Unsigned inspection build (not for Finder registration): %s\n' "$app"
fi
