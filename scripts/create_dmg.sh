#!/usr/bin/env bash
set -euo pipefail

# Packages build/maccinate.app into a drag-to-Applications compressed DMG + SHA256 checksum.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_NAME="maccinate"
APP_VERSION="${APP_VERSION:-0.1.0}"
OUT_DIR="${ROOT_DIR}/build"
APP_BUNDLE="${OUT_DIR}/${APP_NAME}.app"
DMG_NAME="${APP_NAME}-${APP_VERSION}.dmg"
DMG_PATH="${OUT_DIR}/${DMG_NAME}"
STAGE_DIR="${OUT_DIR}/dmg-staging"

if [[ ! -d "${APP_BUNDLE}" ]]; then
    echo "Error: ${APP_BUNDLE} not found. Run ./scripts/build_app.sh first." >&2
    exit 1
fi

echo "==> Staging ${DMG_NAME}..."
rm -rf "${STAGE_DIR}" "${DMG_PATH}"
mkdir -p "${STAGE_DIR}"
cp -R "${APP_BUNDLE}" "${STAGE_DIR}/${APP_NAME}.app"
ln -s /Applications "${STAGE_DIR}/Applications"

echo "==> Creating compressed disk image ${DMG_PATH}..."
hdiutil create \
    -volname "${APP_NAME} ${APP_VERSION}" \
    -srcfolder "${STAGE_DIR}" \
    -ov \
    -format UDZO \
    "${DMG_PATH}"

rm -rf "${STAGE_DIR}"

if [[ -n "${SIGN_IDENTITY:-}" && "${SIGN_IDENTITY}" != "-" ]]; then
    echo "==> Signing ${DMG_PATH}..."
    codesign --force --timestamp --sign "${SIGN_IDENTITY}" "${DMG_PATH}"
fi

(cd "${OUT_DIR}" && shasum -a 256 "${DMG_NAME}" > SHA256SUMS.txt)
echo "==> Created: ${DMG_PATH}"
cat "${OUT_DIR}/SHA256SUMS.txt"
