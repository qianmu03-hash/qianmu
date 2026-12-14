#!/bin/bash
# 千慕 · 有 Mac 时一键出未签名 IPA
# 用法：把整个 qianmu 目录拷到 Mac，进目录后 bash build-mac.sh
set -euo pipefail
cd "$(dirname "$0")"

if [ ! -d App/BundledIdentity ] || [ ! -f App/BundledIdentity/private.x963 ]; then
  echo "提示：App/BundledIdentity 里没有 MFi 身份三件套，编译能过，但真车 CarPlay 认证会失败。"
fi

python3 Tools/generate_project.py

rm -rf build
xcodebuild \
  -project TDSCarKit.xcodeproj \
  -scheme TDSCarKit \
  -configuration Release \
  -sdk iphoneos \
  -destination 'generic/platform=iOS' \
  -derivedDataPath build \
  CODE_SIGNING_ALLOWED=NO \
  CODE_SIGNING_REQUIRED=NO \
  CODE_SIGN_IDENTITY="" \
  CODE_SIGN_ENTITLEMENTS="" \
  DEVELOPMENT_TEAM="" \
  build

APP_DIR="$(find build/Build/Products/Release-iphoneos -maxdepth 1 -name '*.app' | head -n 1)"
rm -rf Payload QianMu-unsigned.ipa
mkdir -p Payload
cp -R "$APP_DIR" Payload/
zip -qry QianMu-unsigned.ipa Payload
shasum -a 256 QianMu-unsigned.ipa
echo "完成：$(pwd)/QianMu-unsigned.ipa"