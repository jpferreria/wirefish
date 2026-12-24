#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_NAME="Wirefish"
VERSION="0.5.0"
REBUILD=false

for arg in "$@"; do
  case "$arg" in
    --rebuild)
      REBUILD=true
      ;;
    -h|--help)
      echo "Usage: $0 [version] [--rebuild]"
      exit 0
      ;;
    *)
      VERSION="$arg"
      ;;
  esac
done

DIST_DIR="$ROOT_DIR/dist"
APP_BUNDLE="$DIST_DIR/$APP_NAME.app"
DMG_PATH="$DIST_DIR/${APP_NAME}-${VERSION}.dmg"

if [[ "$REBUILD" == true || ! -d "$APP_BUNDLE" ]]; then
  "$ROOT_DIR/scripts/build-app.sh"
fi

if [[ ! -d "$APP_BUNDLE" ]]; then
  echo "Error: Expected app bundle at $APP_BUNDLE" >&2
  exit 1
fi

STAGING_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "$STAGING_DIR"
}
trap cleanup EXIT

cp -R "$APP_BUNDLE" "$STAGING_DIR/"
ln -s /Applications "$STAGING_DIR/Applications"

echo "Creating $DMG_PATH..."
hdiutil create \
  -volname "$APP_NAME" \
  -srcfolder "$STAGING_DIR" \
  -ov \
  -format UDZO \
  "$DMG_PATH"

echo "Verifying $DMG_PATH..."
hdiutil verify "$DMG_PATH"

SIZE="$(ls -lh "$DMG_PATH" | awk '{print $5}')"
SHA256="$(shasum -a 256 "$DMG_PATH" | awk '{print $1}')"

echo "Created: $DMG_PATH"
echo "Size:    $SIZE"
echo "SHA-256: $SHA256"
