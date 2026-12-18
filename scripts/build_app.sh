#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_NAME="maccinate"
APP_VERSION="${APP_VERSION:-0.1.0}"
BUNDLE_ID="${BUNDLE_ID:-com.maccinate.app}"
SIGN_IDENTITY="${SIGN_IDENTITY:--}"
CONFIG="${CONFIG:-release}"
UNIVERSAL="${UNIVERSAL:-0}"
OUT_DIR="${ROOT_DIR}/build"
APP_BUNDLE="${OUT_DIR}/${APP_NAME}.app"

cd "${ROOT_DIR}"
EXTRA_ARGS=()
if [[ -n "${SWIFT_BUILD_EXTRA_ARGS:-}" ]]; then
    read -r -a EXTRA_ARGS <<< "${SWIFT_BUILD_EXTRA_ARGS}"
fi

rm -rf "${APP_BUNDLE}" "${OUT_DIR}/Maccinate.app"
mkdir -p "${APP_BUNDLE}/Contents/MacOS" "${APP_BUNDLE}/Contents/Resources"

if [[ "${UNIVERSAL}" == "1" ]]; then
    echo "==> Building universal (arm64 + x86_64) ${APP_NAME} v${APP_VERSION} (${CONFIG})..."
    swift build -c "${CONFIG}" --arch arm64 --arch x86_64 ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"} --product Maccinate
    swift build -c "${CONFIG}" --arch arm64 --arch x86_64 ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"} --product maccinate-cli
    BIN_DIR="$(swift build -c "${CONFIG}" --arch arm64 --arch x86_64 ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"} --show-bin-path)"
else
    echo "==> Building ${APP_NAME} v${APP_VERSION} (${CONFIG})..."
    swift build -c "${CONFIG}" ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"} --product Maccinate
    swift build -c "${CONFIG}" ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"} --product maccinate-cli
    BIN_DIR="$(swift build -c "${CONFIG}" ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"} --show-bin-path)"
fi

echo "==> Assembling ${APP_BUNDLE}..."
cp "${BIN_DIR}/Maccinate" "${APP_BUNDLE}/Contents/MacOS/${APP_NAME}"
cp "${BIN_DIR}/maccinate-cli" "${APP_BUNDLE}/Contents/MacOS/maccinate-cli"
chmod +x "${APP_BUNDLE}/Contents/MacOS/${APP_NAME}" "${APP_BUNDLE}/Contents/MacOS/maccinate-cli"

# Generate multi-resolution app icon (.icns)
swift "${ROOT_DIR}/scripts/generate_icon.swift" "${APP_BUNDLE}/Contents/Resources/AppIcon.icns"

cat > "${APP_BUNDLE}/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>${APP_NAME}</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleIdentifier</key>
    <string>${BUNDLE_ID}</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>${APP_NAME}</string>
    <key>CFBundleDisplayName</key>
    <string>${APP_NAME}</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>${APP_VERSION}</string>
    <key>CFBundleVersion</key>
    <string>${APP_VERSION}</string>
    <key>LSMinimumSystemVersion</key>
    <string>14.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>NSPrincipalClass</key>
    <string>NSApplication</string>
</dict>
</plist>
EOF

echo "==> Code-signing ${APP_BUNDLE} with identity '${SIGN_IDENTITY}'..."
if [[ "${SIGN_IDENTITY}" == "-" ]]; then
    codesign --force --deep --sign - "${APP_BUNDLE}"
else
    codesign --force --deep --options runtime --timestamp --sign "${SIGN_IDENTITY}" "${APP_BUNDLE}"
fi
codesign --verify --deep --strict "${APP_BUNDLE}"

echo ""
echo "Built & signed: ${APP_BUNDLE}"
echo "To install: cp -R \"${APP_BUNDLE}\" /Applications/"
echo "To launch:  open \"${APP_BUNDLE}\""
