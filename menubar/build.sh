#!/bin/zsh
# VPN OTP.app 을 빌드해서 ~/Applications 에 설치합니다.
set -e
cd "$(dirname "$0")"
# Swift 5 언어 모드, macOS 13 이상 (Info.plist 의 LSMinimumSystemVersion 과 맞춤)
SWIFTFLAGS=(-swift-version 5 -target "$(uname -m)-apple-macos13.0")
if [[ "$1" == "test" ]]; then
  # 테스트 전용 빌드 (테스트 훅 포함). 설치하지 않음.
  mkdir -p build
  swiftc "${SWIFTFLAGS[@]}" -D DEBUG -Onone main.swift -o build/VPNOTP-debug
  codesign --force -s - build/VPNOTP-debug
  exit 0
fi
APP="build/VPN OTP.app"
rm -rf build
mkdir -p "$APP/Contents/MacOS"
swiftc "${SWIFTFLAGS[@]}" -O main.swift -o "$APP/Contents/MacOS/VPNOTP"
cat > "$APP/Contents/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>VPN OTP</string>
  <key>CFBundleIdentifier</key><string>local.vpn-otp</string>
  <key>CFBundleExecutable</key><string>VPNOTP</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>LSUIElement</key><true/>
</dict>
</plist>
EOF
codesign --force -s - "$APP"
if [[ "$1" == "install" ]]; then
  pkill -x VPNOTP 2>/dev/null || true
  for _ in {1..50}; do pgrep -x VPNOTP >/dev/null || break; sleep 0.1; done   # 완전히 꺼질 때까지 대기
  rm -rf ~/Applications/"VPN OTP.app"
  cp -R "$APP" ~/Applications/
  open ~/Applications/"VPN OTP.app"
  echo "설치 완료: ~/Applications/VPN OTP.app"
fi
