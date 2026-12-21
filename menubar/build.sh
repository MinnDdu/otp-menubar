#!/bin/zsh
# otp-menubar.app 을 빌드해서 ~/Applications 에 설치합니다.
set -e
cd "$(dirname "$0")"
NAME="otp-menubar"
# 번들 ID 는 예전 이름(VPN OTP) 시절 값을 그대로 씁니다. main.swift 의 키체인 서비스 이름과 함께
# 바꾸지 마세요: 바꾸면 기존에 저장한 계정과 로그인 항목을 새 앱이 이어받지 못합니다.
BUNDLE_ID="local.vpn-otp"
# Swift 5 언어 모드, macOS 13 이상 (Info.plist 의 LSMinimumSystemVersion 과 맞춤)
SWIFTFLAGS=(-swift-version 5 -target "$(uname -m)-apple-macos13.0")
if [[ "$1" == "test" ]]; then
  # 테스트 전용 빌드 (테스트 훅 포함). 설치하지 않음.
  mkdir -p build
  swiftc "${SWIFTFLAGS[@]}" -D DEBUG -Onone main.swift -o "build/$NAME-debug"
  codesign --force -s - "build/$NAME-debug"
  exit 0
fi
APP="build/$NAME.app"
rm -rf build
mkdir -p "$APP/Contents/MacOS"
swiftc "${SWIFTFLAGS[@]}" -O main.swift -o "$APP/Contents/MacOS/$NAME"
cat > "$APP/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>$NAME</string>
  <key>CFBundleIdentifier</key><string>$BUNDLE_ID</string>
  <key>CFBundleExecutable</key><string>$NAME</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>LSUIElement</key><true/>
</dict>
</plist>
EOF
codesign --force -s - "$APP"
if [[ "$1" == "install" ]]; then
  # 예전 이름(VPNOTP)으로 실행 중인 것까지 끔
  pkill -x "$NAME" 2>/dev/null || true
  pkill -x VPNOTP 2>/dev/null || true
  for _ in {1..50}; do pgrep -x "$NAME" >/dev/null || pgrep -x VPNOTP >/dev/null || break; sleep 0.1; done   # 완전히 꺼질 때까지 대기
  OLD=~/Applications/"VPN OTP.app"
  if [[ -d "$OLD" ]]; then
    rm -rf "$OLD"
    echo "예전 이름의 앱(VPN OTP.app)을 지웠습니다. 등록한 계정은 그대로 남아 있습니다."
    echo "'로그인 시 자동 실행'을 켜 두셨다면 메뉴에서 한 번 껐다가 다시 켜 주세요."
  fi
  rm -rf ~/Applications/"$NAME.app"
  mkdir -p ~/Applications
  cp -R "$APP" ~/Applications/
  open ~/Applications/"$NAME.app"
  echo "설치 완료: ~/Applications/$NAME.app"
fi
