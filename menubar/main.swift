// otp-menubar — 메뉴 막대에서 여러 TOTP(구글 OTP) 번호를 보여주고, 고른 번호를 복사하는 작은 앱.
//
// 사용
// - 메뉴 막대 🔑 클릭 또는 ⌃⌥O → 계정 목록 (닫기: esc)
// - 줄을 클릭: 그 줄에 "✓ 복사됨"이 잠깐 표시되고 메뉴가 닫힘 → 바로 ⌘V
// - 숫자키 1–9, 또는 화살표로 고르고 Return: 바로 복사 (메뉴 막대 아이콘이 잠깐 ✓ 로 바뀜)
//
// 보안·안정성 설계
// - 비밀키는 이 앱이 직접 키체인에 저장합니다(항목 하나에 계정마다 otpauth:// 한 줄).
//   키체인 접근 목록(ACL)에 이 앱만 들어가므로 다른 프로그램이 읽으려 하면 macOS가 암호를 묻습니다.
// - 메뉴를 여는 중에는 키체인 암호 창을 띄우지 않습니다(띄우면 메뉴가 멈춤). 허용이 필요하면 메뉴에 버튼으로 안내.
// - 키체인을 읽지 못했을 때는 아무것도 저장하지 않아 기존 계정이 지워지지 않습니다.
//   이 앱이 해석하지 못한 줄도 지우지 않고 그대로 보존합니다.
// - 비밀키나 번호를 꺼내 주는 명령줄 옵션은 없습니다 (--selftest 는 고정 테스트 값만 씀).
// - 복사한 번호는 유니버설 클립보드로 다른 기기에 넘어가지 않게, 클립보드 관리 앱에 기록되지 않게 표시하고
//   60초 뒤 자동으로 지웁니다. 메뉴가 닫히면 메뉴에 그려진 번호와 비밀키 사본도 곧 메모리에서 지웁니다.
import AppKit
import Carbon.HIToolbox
import CryptoKit
import Security
import ServiceManagement
import UniformTypeIdentifiers
import Vision

// 키체인 서비스 이름과 번들 ID(local.vpn-otp)는 앱 이름을 바꾼 뒤에도 그대로 둡니다.
// 바꾸면 기존에 저장한 계정을 새 앱이 찾지 못합니다.
#if DEBUG
let env = ProcessInfo.processInfo.environment
let service = env["OTP_SERVICE"] ?? "local.vpn-otp"
#else
let service = "local.vpn-otp"
#endif
let account = "otp"

// MARK: - 색상

let palette: [NSColor] = [.systemBlue, .systemPurple, .systemPink, .systemOrange,
                          .systemGreen, .systemTeal, .systemIndigo, .systemRed]
let paletteNames = ["파랑", "보라", "분홍", "주황", "초록", "청록", "남색", "빨강"]

/// 실행할 때마다 바뀌지 않는 해시 (Swift 의 hashValue 는 실행마다 달라짐)
func stableIndex(_ s: String, _ n: Int) -> Int {
    var h: UInt32 = 2_166_136_261
    for b in s.utf8 { h = (h ^ UInt32(b)) &* 16_777_619 }
    return Int(h % UInt32(n))
}

func colorDot(_ c: NSColor, size: CGFloat = 12) -> NSImage {
    NSImage(size: NSSize(width: size, height: size), flipped: false) { r in
        c.setFill()
        NSBezierPath(ovalIn: r.insetBy(dx: 0.5, dy: 0.5)).fill()
        return true
    }
}

/// 표시용 이름 정리: 제어 문자(줄바꿈 등) 제거, 길이 제한
func clean(_ s: String, max: Int = 60) -> String {
    let t = s.unicodeScalars.map { CharacterSet.controlCharacters.contains($0) ? " " : String($0) }.joined()
    return String(t.trimmingCharacters(in: .whitespaces).prefix(max))
}

// MARK: - Base32 / TOTP

let b32Alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")

func base32Decode(_ s: String) -> Data? {
    var bits = 0, value = 0
    var out = Data()
    for ch in s.uppercased() where ch != "=" && ch != " " && ch != "-" {
        guard let idx = b32Alphabet.firstIndex(of: ch) else { return nil }
        value = ((value << 5) | idx) & 0xFFFF
        bits += 5
        if bits >= 8 {
            out.append(UInt8((value >> (bits - 8)) & 0xFF))
            bits -= 8
        }
    }
    return out
}

func base32Encode(_ d: Data) -> String {
    var out = "", bits = 0, value = 0
    for byte in d {
        value = ((value << 8) | Int(byte)) & 0xFFFF
        bits += 8
        while bits >= 5 {
            out.append(b32Alphabet[(value >> (bits - 5)) & 31])
            bits -= 5
        }
    }
    if bits > 0 { out.append(b32Alphabet[(value << (5 - bits)) & 31]) }
    return out
}

/// OTP 해시 알고리즘. 모르는 값은 만들 수 없게 해서 SHA1 로 조용히 바뀌는 일을 막음.
enum OTPAlgo: String {
    case sha1 = "SHA1", sha256 = "SHA256", sha512 = "SHA512", md5 = "MD5"

    /// otpauth:// 의 algorithm 값 해석. "sha-256", "HmacSHA256" 같은 표기도 받고, 모르는 값은 nil.
    init?(uriValue: String) {
        var k = uriValue.uppercased().filter { $0.isLetter || $0.isNumber }
        if k.hasPrefix("HMAC") { k.removeFirst(4) }
        self.init(rawValue: k)
    }

    /// 구글 OTP 내보내기(protobuf)의 Algorithm 값. 0(미지정)은 SHA1, 모르는 값은 nil.
    init?(migrationValue v: UInt64) {
        switch v {
        case 0, 1: self = .sha1
        case 2: self = .sha256
        case 3: self = .sha512
        case 4: self = .md5
        default: return nil
        }
    }
}

func hmac(_ algo: OTPAlgo, key: Data, msg: Data) -> Data {
    let k = SymmetricKey(data: key)
    switch algo {
    case .sha1: return Data(HMAC<Insecure.SHA1>.authenticationCode(for: msg, using: k))
    case .sha256: return Data(HMAC<SHA256>.authenticationCode(for: msg, using: k))
    case .sha512: return Data(HMAC<SHA512>.authenticationCode(for: msg, using: k))
    case .md5: return Data(HMAC<Insecure.MD5>.authenticationCode(for: msg, using: k))
    }
}

func totp(key: Data, at t: Date, digits: Int = 6, period: Int = 30, algo: OTPAlgo = .sha1) -> String {
    var counter = UInt64(max(0, t.timeIntervalSince1970) / Double(period)).bigEndian
    let msg = Data(bytes: &counter, count: 8)
    let mac = [UInt8](hmac(algo, key: key, msg: msg))
    let off = Int(mac[mac.count - 1] & 0x0F)
    let bin = (UInt32(mac[off]) & 0x7F) << 24 | UInt32(mac[off + 1]) << 16
        | UInt32(mac[off + 2]) << 8 | UInt32(mac[off + 3])
    var mod: UInt32 = 1
    for _ in 0..<digits { mod *= 10 }
    let s = String(bin % mod)
    return String(repeating: "0", count: digits - s.count) + s
}

func pretty(_ code: String) -> String {
    code.count == 6 ? String(code.prefix(3)) + " " + String(code.suffix(3)) : code
}

// MARK: - 계정 · otpauth:// · 구글 OTP 내보내기(otpauth-migration://)

struct Account {
    var name: String
    var issuer: String
    var secret: Data
    var digits = 6
    var period = 30
    var algo = OTPAlgo.sha1
    var isTOTP = true
    var color: Int? = nil

    /// 비밀키에서 만든 식별자 (메뉴 항목과 저장된 계정을 짝짓는 데 사용)
    var id: String { SHA256.hash(data: secret).prefix(8).map { String(format: "%02x", $0) }.joined() }
    var title: String { !issuer.isEmpty ? issuer : (name.isEmpty ? "(이름 없음)" : name) }
    var subtitle: String { issuer.isEmpty ? "" : name }
    var displayName: String { subtitle.isEmpty ? title : "\(title) · \(subtitle)" }
    var colorIndex: Int { color ?? stableIndex(issuer + "\u{1}" + name, palette.count) }

    func code(at t: Date) -> String { totp(key: secret, at: t, digits: digits, period: period, algo: algo) }
    func secondsLeft(at t: Date) -> Int { period - Int(t.timeIntervalSince1970) % period }
}

func readVarint(_ b: [UInt8], _ i: inout Int) -> UInt64? {
    var shift: UInt64 = 0, v: UInt64 = 0
    while i < b.count && shift < 64 {
        let c = b[i]; i += 1
        v |= UInt64(c & 0x7F) << shift
        if c & 0x80 == 0 { return v }
        shift += 7
    }
    return nil
}

/// protobuf 필드 목록: (번호, 정수값, 바이트값)
func protoFields(_ b: [UInt8]) -> [(Int, UInt64, [UInt8])]? {
    var i = 0
    var out: [(Int, UInt64, [UInt8])] = []
    while i < b.count {
        guard let key = readVarint(b, &i) else { return nil }
        let num = Int(truncatingIfNeeded: key >> 3)
        switch key & 7 {
        case 0:
            guard let v = readVarint(b, &i) else { return nil }
            out.append((num, v, []))
        case 2:
            guard let n = readVarint(b, &i), n <= UInt64(b.count - i) else { return nil }
            out.append((num, 0, Array(b[i..<i + Int(n)])))
            i += Int(n)
        case 1:
            guard b.count - i >= 8 else { return nil }; i += 8
        case 5:
            guard b.count - i >= 4 else { return nil }; i += 4
        default:
            return nil
        }
    }
    return out
}

func parseURI(_ s: String) -> [Account] {
    guard let c = URLComponents(string: s.trimmingCharacters(in: .whitespacesAndNewlines)) else { return [] }
    var q: [String: String] = [:]
    for item in c.queryItems ?? [] { q[item.name] = item.value }

    if c.scheme == "otpauth" {
        guard let sec = q["secret"].flatMap(base32Decode), !sec.isEmpty else { return [] }
        var a = Account(name: clean(String(c.path.drop(while: { $0 == "/" }))), issuer: clean(q["issuer"] ?? ""), secret: sec)
        a.isTOTP = c.host == "totp"
        if let d = q["digits"].flatMap(Int.init), (6...8).contains(d) { a.digits = d }
        if let p = q["period"].flatMap(Int.init), (1...3600).contains(p) { a.period = p }
        // 모르는 알고리즘이면 계정을 받지 않음 (틀린 번호를 보여주는 것보다 나음).
        // 키체인에 저장된 줄이라면 loadStore 가 extra 로 그대로 보존함.
        if let raw = q["algorithm"], !raw.isEmpty {
            guard let al = OTPAlgo(uriValue: raw) else { return [] }
            a.algo = al
        }
        if let ci = q["color"].flatMap(Int.init), palette.indices.contains(ci) { a.color = ci }
        // "발급자:계정" 형식의 이름에서 중복 제거
        if !a.issuer.isEmpty && a.name.hasPrefix(a.issuer + ":") { a.name = String(a.name.dropFirst(a.issuer.count + 1)) }
        return [a]
    }

    if c.scheme == "otpauth-migration", var data = q["data"] {
        data += String(repeating: "=", count: (4 - data.count % 4) % 4)
        guard let raw = Data(base64Encoded: data), let top = protoFields([UInt8](raw)) else { return [] }
        var result: [Account] = []
        for (num, _, bytes) in top where num == 1 {
            guard let f = protoFields(bytes) else { continue }
            var a = Account(name: "", issuer: "", secret: Data())
            var algoOK = true
            for (n, v, b) in f {
                switch n {
                case 1: a.secret = Data(b)
                case 2: a.name = clean(String(decoding: b, as: UTF8.self))
                case 3: a.issuer = clean(String(decoding: b, as: UTF8.self))
                case 4:
                    if let al = OTPAlgo(migrationValue: v) { a.algo = al } else { algoOK = false }
                case 5: a.digits = v == 2 ? 8 : 6
                case 6: a.isTOTP = v != 1   // 1 = HOTP
                default: break
                }
            }
            if !a.issuer.isEmpty && a.name.hasPrefix(a.issuer + ":") { a.name = String(a.name.dropFirst(a.issuer.count + 1)) }
            if algoOK && !a.secret.isEmpty { result.append(a) }
        }
        return result
    }
    return []
}

func makeURI(_ a: Account) -> String {
    var c = URLComponents()
    c.scheme = "otpauth"
    c.host = "totp"
    c.path = "/" + a.name
    var items = [
        URLQueryItem(name: "secret", value: base32Encode(a.secret)),
        URLQueryItem(name: "issuer", value: a.issuer),
        URLQueryItem(name: "digits", value: String(a.digits)),
        URLQueryItem(name: "period", value: String(a.period)),
        URLQueryItem(name: "algorithm", value: a.algo.rawValue),
    ]
    if let ci = a.color { items.append(URLQueryItem(name: "color", value: String(ci))) }
    c.queryItems = items
    return c.string ?? ""
}

// MARK: - QR 이미지 읽기 (Vision → 실패 시 CoreImage)

func readQRCodes(_ url: URL) -> [String] {
    guard let img = CIImage(contentsOf: url, options: [.applyOrientationProperty: true]) else { return [] }
    var found = Set<String>()
    let req = VNDetectBarcodesRequest()
    req.symbologies = [.qr]
    try? VNImageRequestHandler(ciImage: img, options: [:]).perform([req])
    for r in req.results ?? [] { if let s = r.payloadStringValue { found.insert(s) } }
    if found.isEmpty,
       let det = CIDetector(ofType: CIDetectorTypeQRCode, context: nil,
                            options: [CIDetectorAccuracy: CIDetectorAccuracyHigh]) {
        for f in det.features(in: img) {
            if let q = f as? CIQRCodeFeature, let s = q.messageString { found.insert(s) }
        }
    }
    return found.sorted()
}

func accountsInImage(_ url: URL) -> [Account] {
    var seen: [Account] = []
    for a in readQRCodes(url).flatMap(parseURI) where a.isTOTP && !seen.contains(where: { $0.secret == a.secret }) {
        seen.append(a)
    }
    return seen
}

// MARK: - 키체인

func kcQuery(forAdd: Bool = false) -> [String: Any] {
    var q: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
    ]
    #if DEBUG
    // 테스트 전용: 로그인 키체인 대신 별도 테스트 키체인 사용
    if let path = env["OTP_TEST_KEYCHAIN"] {
        var kc: SecKeychain?
        SecKeychainOpen(path, &kc)
        if let kc = kc {
            if forAdd { q[kSecUseKeychain as String] = kc } else { q[kSecMatchSearchList as String] = [kc] }
        }
    }
    #endif
    return q
}

enum KCResult { case ok(String), notFound, failed(OSStatus) }

/// allowUI=false 이면 암호 창을 띄우지 않고 바로 errSecInteractionNotAllowed 로 실패 (메뉴 멈춤 방지)
func kcRead(allowUI: Bool) -> KCResult {
    var q = kcQuery()
    q[kSecReturnData as String] = true
    q[kSecMatchLimit as String] = kSecMatchLimitOne
    if !allowUI {
        q[kSecUseAuthenticationUI as String] = kSecUseAuthenticationUIFail
        SecKeychainSetUserInteractionAllowed(false)
    }
    defer { if !allowUI { SecKeychainSetUserInteractionAllowed(true) } }
    var out: CFTypeRef?
    let st = SecItemCopyMatching(q as CFDictionary, &out)
    if st == errSecItemNotFound { return .notFound }
    guard st == errSecSuccess, let d = out as? Data, let s = String(data: d, encoding: .utf8) else {
        return .failed(st == errSecSuccess ? errSecDecode : st)
    }
    return .ok(s)
}

func kcWrite(_ value: String) -> OSStatus {
    // 덮어쓰기(update) 먼저: 지우고 새로 만드는 방식은 중간에 실패하면 계정이 사라질 수 있음
    let st = SecItemUpdate(kcQuery() as CFDictionary, [kSecValueData as String: Data(value.utf8)] as CFDictionary)
    if st != errSecItemNotFound { return st }
    var q = kcQuery(forAdd: true)
    q[kSecValueData as String] = Data(value.utf8)
    q[kSecAttrLabel as String] = "otp-menubar"
    return SecItemAdd(q as CFDictionary, nil)
}

func kcDelete() -> OSStatus {
    SecItemDelete(kcQuery() as CFDictionary)
}

/// 저장 내용: 해석한 계정 + 해석하지 못한 줄(지우지 않고 보존)
struct Store {
    var accounts: [Account] = []
    var extra: [String] = []
}

enum LoadResult { case ok(Store), needsPermission, failed(OSStatus) }

func loadStore(allowUI: Bool) -> LoadResult {
    switch kcRead(allowUI: allowUI) {
    case .notFound:
        return .ok(Store())
    case .failed(let st):
        // 암호 창 없이 읽을 때 접근 목록에 없으면 errSecAuthFailed 또는 errSecInteractionNotAllowed
        if st == errSecInteractionNotAllowed || (!allowUI && st == errSecAuthFailed) { return .needsPermission }
        return .failed(st)
    case .ok(let s):
        var store = Store()
        for line in s.split(whereSeparator: \.isNewline).map(String.init) where !line.isEmpty {
            let accs = parseURI(line).filter { $0.isTOTP }
            if accs.isEmpty {
                store.extra.append(line)
            } else {
                for a in accs where !store.accounts.contains(where: { $0.secret == a.secret }) { store.accounts.append(a) }
            }
        }
        return .ok(store)
    }
}

func saveStore(_ s: Store) -> OSStatus {
    let lines = s.accounts.map(makeURI) + s.extra
    if lines.isEmpty {
        let st = kcDelete()
        return st == errSecItemNotFound ? errSecSuccess : st
    }
    return kcWrite(lines.joined(separator: "\n"))
}

func errorText(_ st: OSStatus) -> String {
    (SecCopyErrorMessageString(st, nil) as String? ?? "알 수 없는 오류") + " (\(st))"
}

func leastUsedColor(_ accs: [Account]) -> Int {
    var counts = Array(repeating: 0, count: palette.count)
    for a in accs { counts[a.colorIndex] += 1 }
    return counts.indices.min { counts[$0] < counts[$1] } ?? 0
}

// MARK: - 명령줄 (비밀키를 꺼내는 옵션은 없음)

let args = CommandLine.arguments
if args.contains("--selftest") {
    let k = Data("12345678901234567890".utf8)
    let k256 = Data("12345678901234567890123456789012".utf8)
    let k512 = Data("1234567890123456789012345678901234567890123456789012345678901234".utf8)
    // RFC 6238 부록 B 테스트 값 (SHA1 · SHA256 · SHA512, 8자리)
    let rfc: [(TimeInterval, String, String, String)] = [
        (59, "94287082", "46119246", "90693936"),
        (1111111109, "07081804", "68084774", "25091201"),
        (20000000000, "65353130", "77737706", "47863826"),
    ]
    var ok = true
    for (t, s1, s256, s512) in rfc {
        let d = Date(timeIntervalSince1970: t)
        ok = ok && totp(key: k, at: d, digits: 8) == s1
        ok = ok && totp(key: k256, at: d, digits: 8, algo: .sha256) == s256
        ok = ok && totp(key: k512, at: d, digits: 8, algo: .sha512) == s512
    }
    ok = ok && base32Decode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ") == k
    for n in 0..<40 {   // base32 왕복
        let d = Data((0..<n).map { UInt8(truncatingIfNeeded: $0 &* 37 &+ 11) })
        ok = ok && base32Decode(base32Encode(d)) == d
    }
    // 여러 계정 저장 형식 왕복 (이름에 한글·공백·특수문자, 색상)
    let list = [Account(name: "me@example.com", issuer: "Company VPN", secret: k, color: 3),
                Account(name: "깃허브 계정 & test/1", issuer: "", secret: k256, digits: 8, period: 60, algo: .sha256),
                Account(name: "x", issuer: "Y", secret: k512, algo: .sha512)]
    let back = list.map(makeURI).joined(separator: "\n").split(separator: "\n").flatMap { parseURI(String($0)) }
    ok = ok && back.count == list.count && zip(list, back).allSatisfy {
        $0.secret == $1.secret && $0.name == $1.name && $0.issuer == $1.issuer && $0.color == $1.color
            && $0.digits == $1.digits && $0.period == $1.period && $0.algo == $1.algo
    }
    ok = ok && clean("a\nb\tc") == "a b c" && stableIndex("Company VPN\u{1}me", 8) == stableIndex("Company VPN\u{1}me", 8)
    ok = ok && parseURI("otpauth-migration://offline?data=%%%").isEmpty      // 잘못된 입력에 죽지 않기
    ok = ok && parseURI("otpauth-migration://offline?data=CgY=").isEmpty
    ok = ok && parseURI("otpauth://hotp/x?secret=GEZDGNBV").first?.isTOTP == false
    // algorithm 값: 흔한 다른 표기는 정규화, 모르는 값은 거부 (예전엔 SHA1 로 조용히 바뀌었음)
    let algoCases: [(String, OTPAlgo?)] = [
        ("SHA1", .sha1), ("sha256", .sha256), ("SHA-256", .sha256), ("sha_512", .sha512),
        ("HmacSHA512", .sha512), ("md5", .md5), ("SHA3-256", nil), ("SHA224", nil), ("BLAKE2", nil),
    ]
    for (v, want) in algoCases {
        ok = ok && parseURI("otpauth://totp/x?secret=GEZDGNBV&algorithm=\(v)").first?.algo == want
    }
    ok = ok && parseURI("otpauth://totp/x?secret=GEZDGNBV&algorithm=").first?.algo == .sha1   // 빈 값은 기본값
    ok = ok && parseURI("otpauth://totp/x?secret=GEZDGNBV").first?.algo == .sha1
    // 구글 OTP 내보내기 샘플: SHA1·6자리 / SHA512·8자리(한글 발급자) / 모르는 알고리즘(7) 계정은 건너뜀
    let mig = parseURI("otpauth-migration://offline?data="
        + "CkAKFDEyMzQ1Njc4OTAxMjM0NTY3ODkwEhlFeGFtcGxlOmFsaWNlQGV4YW1wbGUuY29tGgdFeGFtcGxlIAEoATACClgKQDEy"
        + "MzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDEyMzQSA2JvYhoJ6rmD"
        + "7ZeI67iMIAMoAjACCjEKIDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDEyEgVjYXJvbBoAIAcoATACEAEYASAAKJWa7zo%3D")
    ok = ok && mig.count == 2
    if mig.count == 2 {
        ok = ok && mig[0].secret == k && mig[0].name == "alice@example.com" && mig[0].issuer == "Example"
        ok = ok && mig[0].algo == .sha1 && mig[0].digits == 6 && mig[0].isTOTP
        ok = ok && mig[1].secret == k512 && mig[1].name == "bob" && mig[1].issuer == "깃허브"
        ok = ok && mig[1].algo == .sha512 && mig[1].digits == 8 && mig[1].isTOTP
        ok = ok && mig[1].code(at: Date(timeIntervalSince1970: 59)) == "90693936"
    }
    print(ok ? "selftest ok" : "selftest FAILED")
    exit(ok ? 0 : 1)
}
#if DEBUG
func debugStore() -> Store {
    if case .ok(let s) = loadStore(allowUI: true) { return s }
    print("keychain read failed"); exit(1)
}
if args.count == 3 && args[1] == "--test-import" {
    var s = debugStore()
    let found = accountsInImage(URL(fileURLWithPath: args[2]))
    var added = 0
    for var a in found where !s.accounts.contains(where: { $0.secret == a.secret }) {
        a.color = leastUsedColor(s.accounts); s.accounts.append(a); added += 1
    }
    print("found \(found.count), added \(added), total \(s.accounts.count), status \(saveStore(s))")
    exit(0)
}
if args.count == 3 && args[1] == "--test-raw-append" {   // 해석 못 하는 줄 보존 테스트
    var s = debugStore(); s.extra.append(args[2]); print("status \(saveStore(s))"); exit(0)
}
if args.contains("--test-print") {
    let s = debugStore(), now = Date()
    for a in s.accounts { print("\(a.displayName)=\(a.code(at: now)) color=\(a.colorIndex)") }
    print("extra=\(s.extra.count)")
    exit(0)
}
if args.contains("--test-read-noui") {
    switch loadStore(allowUI: false) {
    case .ok(let s): print("ok \(s.accounts.count)")
    case .needsPermission: print("needsPermission")
    case .failed(let st): print("failed \(st)")
    }
    exit(0)
}
#endif

// MARK: - 전역 단축키 (⌃⌥O) — 손쉬운 사용 권한 없이 동작하는 Carbon API

var hotKeyAction: (() -> Void)?
var hotKeyRef: EventHotKeyRef?

func registerHotKey() -> Bool {
    var spec = EventTypeSpec(eventClass: OSType(kEventClassKeyboard), eventKind: UInt32(kEventHotKeyPressed))
    InstallEventHandler(GetApplicationEventTarget(), { _, _, _ in
        DispatchQueue.main.async { hotKeyAction?() }
        return noErr
    }, 1, &spec, nil, nil)
    let id = EventHotKeyID(signature: OSType(0x4F545031), id: 1)  // 'OTP1'
    return RegisterEventHotKey(UInt32(kVK_ANSI_O), UInt32(controlKey | optionKey), id,
                               GetApplicationEventTarget(), 0, &hotKeyRef) == noErr
}

/// 메뉴가 열려 있는 동안(이벤트 추적 모드)에도 동작하는 타이머
@discardableResult
func after(_ seconds: Double, _ f: @escaping () -> Void) -> Timer {
    let t = Timer(timeInterval: seconds, repeats: false) { _ in f() }
    RunLoop.main.add(t, forMode: .common)
    return t
}

// MARK: - 계정 한 줄 (메뉴 안의 사용자 정의 뷰)

final class OTPRowView: NSView {
    enum State { case normal, copied, waiting }
    static let height: CGFloat = 44

    let account: Account
    let number: Int          // 1–9 단축키 번호, 0 = 없음
    var isLast = false
    var hideSeparator = false        // 이 줄이나 아래 줄이 강조돼 있으면 구분선 생략
    var state: State = .normal { didSet { needsDisplay = true } }
    var onPress: ((OTPRowView) -> Void)?
    var previewHighlight = false

    init(account: Account, number: Int, width: CGFloat) {
        self.account = account
        self.number = number
        super.init(frame: NSRect(x: 0, y: 0, width: width, height: Self.height))
        autoresizingMask = [.width]
        setAccessibilityElement(true)
        setAccessibilityRole(.button)
        setAccessibilityLabel(account.displayName)
    }
    required init?(coder: NSCoder) { fatalError("not used") }

    override var isFlipped: Bool { true }
    override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }
    override func mouseUp(with event: NSEvent) { onPress?(self) }
    override func accessibilityPerformPress() -> Bool { onPress?(self); return true }

    var isHighlightedRow: Bool { previewHighlight || (enclosingMenuItem?.isHighlighted ?? false) }

    override func draw(_ dirtyRect: NSRect) {
        let now = Date()
        let r = bounds
        let color = palette[account.colorIndex]
        let pill = NSBezierPath(roundedRect: NSRect(x: 5, y: 1, width: r.width - 10, height: r.height - 2),
                                xRadius: 7, yRadius: 7)
        if state == .copied {
            color.withAlphaComponent(0.22).setFill(); pill.fill()
        } else if isHighlightedRow {
            NSColor.labelColor.withAlphaComponent(0.09).setFill(); pill.fill()
        }

        // 색 배지 + 단축키 번호
        let d: CGFloat = 20
        let badge = NSRect(x: 14, y: (r.height - d) / 2, width: d, height: d)
        color.setFill()
        NSBezierPath(ovalIn: badge).fill()
        if number > 0 {
            let n = NSAttributedString(string: "\(number)", attributes: [
                .font: NSFont.systemFont(ofSize: 11, weight: .bold), .foregroundColor: NSColor.white])
            let s = n.size()
            n.draw(at: NSPoint(x: badge.midX - s.width / 2, y: badge.midY - s.height / 2))
        }

        // 오른쪽: 번호 (곧 바뀌면 주황)
        let soon = account.secondsLeft(at: now) <= 5 && state == .normal
        let codeText = state == .waiting ? "··· ···" : pretty(account.code(at: now))
        let code = NSAttributedString(string: codeText, attributes: [
            .font: NSFont.monospacedDigitSystemFont(ofSize: 19, weight: .semibold),
            .foregroundColor: soon ? NSColor.systemOrange : NSColor.labelColor])
        let cs = code.size()
        let codeX = r.width - 16 - cs.width
        code.draw(at: NSPoint(x: codeX, y: (r.height - cs.height) / 2))
        var rightEdge = codeX - 12

        // 상태 표시: ✓ 복사됨 / 다음 번호 대기
        if state != .normal {
            let tag = NSAttributedString(string: state == .copied ? "✓ 복사됨" : "다음 번호 대기…", attributes: [
                .font: NSFont.systemFont(ofSize: 12, weight: .semibold),
                .foregroundColor: state == .copied ? NSColor.systemGreen : NSColor.secondaryLabelColor])
            let ts = tag.size()
            tag.draw(at: NSPoint(x: rightEdge - ts.width, y: (r.height - ts.height) / 2))
            rightEdge -= ts.width + 10
        }

        // 왼쪽: 이름(굵게) + 계정(작게)
        let nameX = badge.maxX + 10
        let maxW = max(24, rightEdge - nameX)
        let para = NSMutableParagraphStyle()
        para.lineBreakMode = .byTruncatingTail
        let opts: NSString.DrawingOptions = [.usesLineFragmentOrigin, .truncatesLastVisibleLine]
        let title = NSAttributedString(string: account.title, attributes: [
            .font: NSFont.systemFont(ofSize: 13.5, weight: .semibold), .foregroundColor: NSColor.labelColor,
            .paragraphStyle: para])
        let h1 = ceil(title.size().height)
        if account.subtitle.isEmpty {
            title.draw(with: NSRect(x: nameX, y: (r.height - h1) / 2, width: maxW, height: h1), options: opts)
        } else {
            let sub = NSAttributedString(string: account.subtitle, attributes: [
                .font: NSFont.systemFont(ofSize: 11), .foregroundColor: NSColor.secondaryLabelColor,
                .paragraphStyle: para])
            let h2 = ceil(sub.size().height)
            let top = (r.height - h1 - h2) / 2
            title.draw(with: NSRect(x: nameX, y: top, width: maxW, height: h1), options: opts)
            sub.draw(with: NSRect(x: nameX, y: top + h1, width: maxW, height: h2), options: opts)
        }

        // 계정 사이 얇은 구분선
        if !isLast && !hideSeparator && state == .normal && !isHighlightedRow {
            let scale = window?.backingScaleFactor ?? 2
            NSColor.separatorColor.setFill()
            NSRect(x: nameX, y: r.height - 1 / scale, width: r.width - nameX - 14, height: 1 / scale).fill()
        }
    }
}

// MARK: - 메뉴 막대 앱

final class AppDelegate: NSObject, NSApplicationDelegate, NSMenuDelegate {
    let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
    let menu = NSMenu()
    let infoItem = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    let returnItem = NSMenuItem(title: "", action: #selector(returnPressed(_:)), keyEquivalent: "")
    var returnRow: OTPRowView?
    let rowWidth: CGFloat = 340
    var rows: [OTPRowView] = []
    var menuOpen = false
    var session = 0                 // 메뉴를 열 때마다 증가: 이전에 예약된 동작이 새 메뉴를 닫지 않게
    var refreshTimer: Timer?
    var closeTimer: Timer?
    var pendingCopy: Timer?
    var flashGen = 0
    var hotkeyOK = true
    var clipboardClearDelay: TimeInterval = 60
    lazy var keyIcon = symbol("key.fill")
    lazy var checkIcon = symbol("checkmark.circle.fill")

    func symbol(_ name: String) -> NSImage? {
        let img = NSImage(systemSymbolName: name, accessibilityDescription: "otp-menubar")
        img?.isTemplate = true
        return img
    }

    func applicationDidFinishLaunching(_ n: Notification) {
        // 두 번 실행되면 아이콘이 두 개 생기므로 나중에 켜진 쪽이 종료
        if let id = Bundle.main.bundleIdentifier {
            let me = NSRunningApplication.current
            let older = NSRunningApplication.runningApplications(withBundleIdentifier: id).filter { other in
                guard other != me, !other.isTerminated else { return false }
                // 먼저 켜진 쪽이 남음 (실행 시각이 같으면 PID 가 작은 쪽)
                let a = other.launchDate ?? .distantPast, b = me.launchDate ?? .distantFuture
                return a < b || (a == b && other.processIdentifier < me.processIdentifier)
            }
            if !older.isEmpty {
                NSApp.terminate(nil)
                return
            }
        }
        item.button?.image = keyIcon
        item.button?.toolTip = "otp-menubar (⌃⌥O)"
        menu.autoenablesItems = false
        menu.delegate = self
        item.menu = menu
        infoItem.isEnabled = false

        hotKeyAction = { [weak self] in self?.hotkeyPressed() }
        hotkeyOK = registerHotKey()

        #if DEBUG
        log("hotkey: " + (hotkeyOK ? "registered" : "FAILED"))
        if let s = env["OTP_TEST_CLEAR_SECONDS"].flatMap(Double.init) { clipboardClearDelay = s }
        #endif
    }

    func log(_ s: String) {
        #if DEBUG
        let t = String(format: "%.2f", Date().timeIntervalSince1970.truncatingRemainder(dividingBy: 100))
        FileHandle.standardError.write(("[\(t)] " + s + "\n").data(using: .utf8)!)
        #endif
    }

    // MARK: 단축키 — 메뉴 열기 / 닫기

    func hotkeyPressed() {
        log("hotkey: pressed")
        if let modal = NSApp.modalWindow {        // 대화상자가 떠 있으면 그 창을 앞으로
            bringToFront()
            modal.makeKeyAndOrderFront(nil)
            return
        }
        if menuOpen { menu.cancelTracking(); return }   // 한 번 더 누르면 닫기
        var useIcon = true
        #if DEBUG
        if env["OTP_TEST_FORCE_POPUP"] != nil { useIcon = false }
        #endif
        if useIcon, let b = item.button, let w = b.window, item.isVisible, w.occlusionState.contains(.visible) {
            b.performClick(nil)   // 아이콘 바로 아래에 메뉴
            return
        }
        // 아이콘이 노치 뒤에 숨는 등 안 보일 때: 화면 위쪽 가운데에 메뉴 (앱을 활성화하지 않아서 ⌘V 대상이 그대로 유지됨)
        let mouse = NSEvent.mouseLocation
        let screen = NSScreen.screens.first { $0.frame.contains(mouse) } ?? NSScreen.main
        if let f = screen?.visibleFrame {
            menu.popUp(positioning: nil, at: NSPoint(x: f.midX - rowWidth / 2, y: f.maxY - 4), in: nil)
        }
    }

    // MARK: 메뉴 구성

    func menuNeedsUpdate(_ m: NSMenu) {
        guard m === menu else { return }
        closeTimer?.invalidate()
        m.removeAllItems()
        rows = []

        var accounts: [Account] = []
        let loaded = loadStore(allowUI: false)
        switch loaded {
        case .ok(let s): log("menu: state ok \(s.accounts.count)")
        case .needsPermission: log("menu: state needsPermission")
        case .failed(let st): log("menu: state failed \(st)")
        }
        switch loaded {
        case .ok(let s):
            accounts = s.accounts
            if accounts.isEmpty { m.addItem(disabled("등록된 OTP가 없어요 — 아래에서 추가하세요")) }
        case .needsPermission:
            m.addItem(action("🔒 키체인 접근 허용하기…", #selector(requestKeychainAccess)))
            m.addItem(disabled("앱이 업데이트되면 한 번 필요해요 · 로그인 암호 → '항상 허용'"))
        case .failed(let st):
            m.addItem(disabled("⚠️ 키체인 오류: \(errorText(st))"))
        }

        for (i, a) in accounts.enumerated() {
            let row = OTPRowView(account: a, number: i < 9 ? i + 1 : 0, width: rowWidth)
            row.isLast = i == accounts.count - 1
            row.onPress = { [weak self] r in self?.rowPressed(r) }
            let mi = NSMenuItem(title: a.displayName, action: #selector(copyByKey(_:)), keyEquivalent: "")
            mi.target = self
            mi.representedObject = a.id
            mi.view = row
            m.addItem(mi)
            rows.append(row)
        }
        if !accounts.isEmpty { m.addItem(infoItem) }
        // 사용자 정의 뷰 줄에는 단축키가 동작하지 않아서, 숫자키 1–9 는 보이지 않는 항목이 받음
        for (i, a) in accounts.prefix(9).enumerated() {
            let k = NSMenuItem(title: a.displayName, action: #selector(copyByKey(_:)), keyEquivalent: String(i + 1))
            k.keyEquivalentModifierMask = []
            k.target = self
            k.representedObject = a.id
            k.isHidden = true
            k.allowsKeyEquivalentWhenHidden = true
            m.addItem(k)
        }
        if !accounts.isEmpty {
            // 화살표로 고른 계정 줄에서 Return. 계정 줄이 강조됐을 때만 Return 을 받고,
            // 그 밖의 항목·하위 메뉴에서는 macOS 기본 동작을 그대로 둠 (menu(_:willHighlight:) 참고)
            returnItem.keyEquivalent = ""
            returnItem.keyEquivalentModifierMask = []
            returnItem.target = self
            returnItem.isHidden = true
            returnItem.allowsKeyEquivalentWhenHidden = true
            m.addItem(returnItem)
        }

        m.addItem(.separator())
        m.addItem(action("QR 사진에서 추가…", #selector(importQR)))
        m.addItem(action("비밀키 직접 추가…", #selector(manualEntry)))
        if !accounts.isEmpty {
            m.addItem(submenu("이름·색상 바꾸기", accounts, #selector(editAccount(_:))))
            m.addItem(submenu("위로 올리기", accounts, #selector(moveUp(_:)), skipFirst: true))
            m.addItem(submenu("삭제", accounts, #selector(deleteAccount(_:))))
        }
        m.addItem(.separator())
        m.addItem(disabled(hotkeyOK ? "단축키 ⌃⌥O: 이 메뉴 열기 · 닫기는 esc" : "⚠️ 단축키 ⌃⌥O 등록 실패 (다른 앱이 사용 중)"))
        let login = action("로그인 시 자동 실행", #selector(toggleLogin))
        switch SMAppService.mainApp.status {
        case .enabled: login.state = .on
        case .requiresApproval: login.state = .mixed
        default: login.state = .off
        }
        m.addItem(login)
        m.addItem(NSMenuItem(title: "종료", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q"))
        refresh()
    }

    func disabled(_ title: String) -> NSMenuItem {
        let mi = NSMenuItem(title: title, action: nil, keyEquivalent: "")
        mi.isEnabled = false
        return mi
    }

    func action(_ title: String, _ sel: Selector) -> NSMenuItem {
        let mi = NSMenuItem(title: title, action: sel, keyEquivalent: "")
        mi.target = self
        return mi
    }

    func submenu(_ title: String, _ accounts: [Account], _ sel: Selector, skipFirst: Bool = false) -> NSMenuItem {
        let parent = NSMenuItem(title: title, action: nil, keyEquivalent: "")
        let sub = NSMenu()
        sub.autoenablesItems = false
        for (i, a) in accounts.enumerated() {
            let mi = action(a.displayName, sel)
            mi.image = colorDot(palette[a.colorIndex], size: 10)
            mi.representedObject = a.id
            mi.isEnabled = !(skipFirst && i == 0)
            sub.addItem(mi)
        }
        parent.submenu = sub
        return parent
    }

    func menuWillOpen(_ m: NSMenu) {
        guard m === menu else { return }
        menuOpen = true
        session += 1
        highlightedItem = nil
        returnRow = nil
        returnItem.keyEquivalent = ""
        log("menu: open (\(rows.count) accounts)")
        #if DEBUG
        after(0.3) { [weak self] in
            for (i, r) in (self?.rows ?? []).enumerated() {
                if let w = r.window { self?.log("row \(i + 1): \(w.convertToScreen(r.convert(r.bounds, to: nil)))") }
            }
        }
        #endif
        refreshTimer?.invalidate()
        refreshTimer = Timer(timeInterval: 0.5, repeats: true) { [weak self] _ in self?.refresh() }
        RunLoop.main.add(refreshTimer!, forMode: .common)
    }

    func menuDidClose(_ m: NSMenu) {
        guard m === menu else { return }
        menuOpen = false
        log("menu: close")
        refreshTimer?.invalidate()
        refreshTimer = nil
        closeTimer?.invalidate()
        // 비밀키 사본(행 뷰)을 곧 메모리에서 내림. 대기 중인 복사(최대 3초)는 끝까지 수행.
        let s = session
        after(4) { [weak self] in
            guard let self, !self.menuOpen, self.session == s, self.pendingCopy == nil else { return }
            self.menu.removeAllItems()
            self.rows = []
        }
    }

    var highlightedItem: NSMenuItem?

    func menu(_ m: NSMenu, willHighlight item: NSMenuItem?) {
        highlightedItem = item
        if let row = item?.view as? OTPRowView {
            returnRow = row
            returnItem.keyEquivalent = "\r"
        } else {
            // 강조가 사라질 때(메뉴가 닫힐 때 포함)는 returnRow 를 남겨 둠: Return 동작은 닫힌 뒤에 호출됨
            if item != nil { returnRow = nil }
            returnItem.keyEquivalent = ""
        }
        updateSeparators()   // 마우스·키보드로 강조가 옮겨갈 때 다시 그리기
    }

    func updateSeparators() {
        func emphasized(_ r: OTPRowView) -> Bool {
            r.state != .normal || (highlightedItem != nil && r.enclosingMenuItem === highlightedItem)
        }
        for (i, r) in rows.enumerated() {
            r.hideSeparator = i + 1 < rows.count && emphasized(rows[i + 1])
            r.needsDisplay = true
        }
    }

    func refresh() {
        let now = Date()
        for r in rows {
            r.needsDisplay = true
            r.setAccessibilityValue(r.account.code(at: now))
        }
        let left = 30 - Int(now.timeIntervalSince1970) % 30
        let soon = left <= 5
        infoItem.attributedTitle = NSAttributedString(
            string: soon ? "\(left)초 남음 · 곧 바뀌어요" : "\(left)초 남음 · 클릭 또는 숫자키로 복사",
            attributes: [.foregroundColor: soon ? NSColor.systemOrange : NSColor.secondaryLabelColor,
                         .font: NSFont.menuFont(ofSize: 12)])
    }

    // MARK: 복사

    /// 마우스로 줄을 누름: 메뉴 안에 "✓ 복사됨"을 보여 준 뒤 닫음
    func rowPressed(_ row: OTPRowView) {
        for r in rows where r !== row { r.state = .normal }
        performCopy(row.account, row: row)
        updateSeparators()
    }

    /// 숫자키(또는 키보드로 고르고 Return): macOS 가 메뉴를 바로 닫으므로 아이콘으로 확인 표시
    @objc func copyByKey(_ sender: NSMenuItem) {
        guard let id = sender.representedObject as? String,
              let row = rows.first(where: { $0.account.id == id }) else { return }
        performCopy(row.account, row: nil)
    }

    /// 계정 줄이 강조된 상태에서 Return
    @objc func returnPressed(_ sender: NSMenuItem) {
        log("return: \(returnRow?.account.displayName ?? "nil")")
        guard let row = returnRow else { return }
        returnRow = nil
        performCopy(row.account, row: nil)
    }

    func performCopy(_ a: Account, row: OTPRowView?) {
        closeTimer?.invalidate()
        pendingCopy?.invalidate()
        pendingCopy = nil
        let s = session
        let finish = { [weak self] in
            guard let self else { return }
            self.pendingCopy = nil
            self.copy(a.code(at: Date()))
            self.flashIcon()
            self.log("copied: \(a.displayName)")
            guard let row = row, self.menuOpen, self.session == s else { return }
            row.state = .copied
            self.updateSeparators()
            self.closeTimer = after(0.7) { [weak self] in
                guard let self, self.menuOpen, self.session == s else { return }
                self.menu.cancelTracking()
            }
        }
        let left = a.secondsLeft(at: Date())
        if left <= 2 {   // 붙여넣기 전에 바뀔 번호는 피하고 다음 번호를 복사
            row?.state = .waiting
            pendingCopy = after(Double(left) + 0.15, finish)
        } else {
            finish()
        }
    }

    func copy(_ s: String) {
        let pb = NSPasteboard.general
        pb.prepareForNewContents(with: .currentHostOnly)   // 아이폰 등으로 유니버설 클립보드 전송 안 함
        pb.setString(s, forType: .string)
        // 클립보드 관리 앱(Raycast, Alfred, Maccy, Paste 등)에 "기록하지 말 것" 표시
        pb.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        pb.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.TransientType"))
        let count = pb.changeCount
        after(clipboardClearDelay) {
            if pb.changeCount == count { pb.clearContents() }   // 그사이 다른 걸 복사했으면 건드리지 않음
        }
    }

    /// 메뉴 막대 아이콘을 잠깐 ✓ 로 바꿔 복사됐음을 알림
    func flashIcon() {
        flashGen += 1
        let g = flashGen
        item.button?.image = checkIcon
        after(1.3) { [weak self] in
            guard let self, self.flashGen == g else { return }
            self.item.button?.image = self.keyIcon
        }
    }

    // MARK: 대화상자 공통

    /// 대화상자를 띄우기 전에 앱을 앞으로. macOS 14+ 의 activate() 는 거절될 수 있어서 강제 활성화 사용
    func bringToFront() {
        NSApp.activate(ignoringOtherApps: true)
    }

    func alert(_ title: String, _ text: String, buttons: [String] = ["확인"], accessory: NSView? = nil) -> NSApplication.ModalResponse {
        bringToFront()
        let a = NSAlert()
        a.messageText = title
        a.informativeText = text
        for b in buttons { a.addButton(withTitle: b) }
        a.accessoryView = accessory
        if let acc = accessory {
            a.layout()
            a.window.initialFirstResponder = acc.subviews.first(where: { $0 is NSTextField }) ?? acc
        }
        return a.runModal()
    }

    /// 대화상자가 끝나면 원래 쓰던 앱으로 포커스를 돌려줌
    func endDialog() {
        if NSApp.modalWindow == nil { NSApp.hide(nil) }
    }

    /// 수정 전에 키체인을 읽음(필요하면 암호 창). 실패하면 아무것도 바꾸지 않음.
    func storeForEdit() -> Store? {
        guard NSApp.modalWindow == nil else { return nil }   // 대화상자가 겹쳐 뜨지 않게
        switch loadStore(allowUI: true) {
        case .ok(let s):
            return s
        case .needsPermission:
            _ = alert("키체인 접근이 허용되지 않았어요", "기존 계정을 지키기 위해 아무것도 바꾸지 않았어요.")
        case .failed(let st):
            _ = alert("키체인을 읽지 못했어요", "기존 계정을 지키기 위해 아무것도 바꾸지 않았어요.\n\(errorText(st))")
        }
        return nil
    }

    func commit(_ s: Store) -> Bool {
        let st = saveStore(s)
        if st != errSecSuccess { _ = alert("키체인 저장 실패", errorText(st)) }
        return st == errSecSuccess
    }

    @objc func requestKeychainAccess() {
        defer { endDialog() }
        guard NSApp.modalWindow == nil else { return }
        switch loadStore(allowUI: true) {
        case .ok:
            after(0.3) { [weak self] in self?.hotkeyPressed() }   // 허용됐으면 메뉴를 다시 열어 줌
        case .needsPermission, .failed:
            _ = alert("키체인 접근이 거부됐어요",
                      "메뉴에서 다시 '키체인 접근 허용하기'를 누르고, 맥 로그인 암호를 넣은 뒤 '항상 허용'을 눌러 주세요.")
        }
    }

    // MARK: 추가

    @objc func importQR() {
        defer { endDialog() }
        guard var store = storeForEdit() else { return }
        bringToFront()
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.image]
        panel.message = "구글 OTP '계정 내보내기' QR 사진(또는 스크린샷)을 고르세요"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        let found = accountsInImage(url)
        guard !found.isEmpty else {
            if readQRCodes(url).contains(where: { $0.hasPrefix("otpauth") }) {
                _ = alert("지원하지 않는 OTP 형식이에요",
                          "QR은 읽었지만 해시 알고리즘(SHA1·SHA256·SHA512·MD5 외)이나 형식을 지원하지 않아요.")
                return
            }
            _ = alert("QR 코드를 찾지 못했어요",
                      "QR이 크고 선명하게, 정면에서 찍힌 사진으로 다시 시도해 주세요.\n(구글 OTP → 계정 이전 → 계정 내보내기 화면의 QR)")
            return
        }
        let fresh = found.filter { a in !store.accounts.contains { $0.secret == a.secret } }
        guard !fresh.isEmpty else {
            offerTrash(url, title: "이미 모두 등록돼 있어요", text: "이 QR의 계정 \(found.count)개는 이미 들어 있어요.")
            return
        }
        guard let chosen = chooseAccounts(found, existing: store.accounts), !chosen.isEmpty else { return }
        add(chosen, to: &store, sourceImage: url)
    }

    func chooseAccounts(_ found: [Account], existing: [Account]) -> [Account]? {
        if found.count == 1 { return found }
        let rowH: CGFloat = 24, w: CGFloat = 340
        let doc = FlippedView(frame: NSRect(x: 0, y: 0, width: w, height: rowH * CGFloat(found.count)))
        var boxes: [NSButton] = []
        for (i, a) in found.enumerated() {
            let dup = existing.contains { $0.secret == a.secret }
            let b = NSButton(checkboxWithTitle: a.displayName + (dup ? "  (이미 등록됨)" : ""), target: nil, action: nil)
            b.state = dup ? .off : .on
            b.isEnabled = !dup
            b.frame = NSRect(x: 0, y: CGFloat(i) * rowH, width: w, height: rowH)
            doc.addSubview(b)
            boxes.append(b)
        }
        let sv = NSScrollView(frame: NSRect(x: 0, y: 0, width: w, height: min(doc.frame.height, 288)))
        sv.documentView = doc
        sv.hasVerticalScroller = doc.frame.height > 288
        sv.drawsBackground = false
        guard alert("추가할 계정을 고르세요", "QR에서 \(found.count)개를 찾았어요.",
                    buttons: ["추가", "취소"], accessory: sv) == .alertFirstButtonReturn else { return nil }
        return found.enumerated().filter { boxes[$0.offset].state == .on }.map(\.element)
    }

    func add(_ new: [Account], to store: inout Store, sourceImage: URL?) {
        var added: [Account] = []
        for var a in new where !store.accounts.contains(where: { $0.secret == a.secret }) {
            if a.color == nil { a.color = leastUsedColor(store.accounts) }
            store.accounts.append(a)
            added.append(a)
        }
        guard !added.isEmpty, commit(store) else { return }
        let now = Date()
        let lines = added.map { "• \($0.displayName): \(pretty($0.code(at: now)))" }.joined(separator: "\n")
        let text = "지금 번호:\n\(lines)\n\n폰의 구글 OTP 번호와 같은지 확인하세요."
        if let url = sourceImage {
            offerTrash(url, title: "\(added.count)개 추가됨", text: text)
        } else {
            _ = alert("추가됨", text)
        }
    }

    func offerTrash(_ url: URL, title: String, text: String) {
        let t = text + "\n\n⚠️ 이 QR 사진에는 비밀키가 그대로 들어 있어요. 휴지통으로 옮길까요?\n"
            + "(옮긴 뒤 휴지통도 비워 주세요. 폰 사진 앱·iCloud 사진에 원본이 있으면 '최근 삭제된 항목'까지 지워 주세요.)"
        if alert(title, t, buttons: ["사진을 휴지통으로", "그대로 두기"]) == .alertFirstButtonReturn {
            NSWorkspace.shared.recycle([url]) { _, err in
                guard let err = err else { return }
                DispatchQueue.main.async {   // 완료 처리는 다른 스레드에서 올 수 있음: 화면 작업은 메인에서
                    _ = self.alert("휴지통으로 옮기지 못했어요", err.localizedDescription)
                    self.endDialog()
                }
            }
        }
    }

    @objc func manualEntry() {
        defer { endDialog() }
        guard var store = storeForEdit() else { return }
        let nameField = NSTextField(frame: NSRect(x: 0, y: 32, width: 300, height: 24))
        nameField.placeholderString = "이름 (예: GitHub)"
        let secretField = NSSecureTextField(frame: NSRect(x: 0, y: 0, width: 300, height: 24))
        secretField.placeholderString = "비밀키 (예: JBSWY3DPEHPK3PXP) 또는 otpauth://…"
        let box = NSView(frame: NSRect(x: 0, y: 0, width: 300, height: 56))
        box.addSubview(nameField)
        box.addSubview(secretField)
        nameField.nextKeyView = secretField
        guard alert("비밀키 직접 추가", "서비스의 2단계 인증 설정 화면에서 'QR을 스캔할 수 없나요?' 같은 메뉴를 누르면 나오는 문자열을 붙여넣으세요.",
                    buttons: ["추가", "취소"], accessory: box) == .alertFirstButtonReturn else { return }
        let raw = secretField.stringValue.trimmingCharacters(in: .whitespacesAndNewlines)
        let name = clean(nameField.stringValue)
        var acc: Account
        if raw.hasPrefix("otpauth"), let a = parseURI(raw).first(where: { $0.isTOTP }) {
            acc = a
            if !name.isEmpty { acc.name = name; acc.issuer = "" }
        } else if raw.hasPrefix("otpauth") {
            _ = alert("이 otpauth 주소는 쓸 수 없어요", "비밀키가 없거나, TOTP가 아니거나, 지원하지 않는 알고리즘(SHA1·SHA256·SHA512·MD5 외)이에요.")
            return
        } else if let key = base32Decode(raw), key.count >= 10 {
            acc = Account(name: name.isEmpty ? "OTP \(store.accounts.count + 1)" : name, issuer: "", secret: key)
        } else {
            _ = alert("올바른 비밀키가 아니에요", "A–Z, 2–7 로 된 문자열이어야 해요.")
            return
        }
        if store.accounts.contains(where: { $0.secret == acc.secret }) {
            _ = alert("이미 등록된 비밀키예요", "")
            return
        }
        add([acc], to: &store, sourceImage: nil)
    }

    // MARK: 이름·색상 · 순서 · 삭제

    func indexFor(_ sender: NSMenuItem, in store: Store) -> Int? {
        guard let id = sender.representedObject as? String else { return nil }
        return store.accounts.firstIndex { $0.id == id }
    }

    @objc func editAccount(_ sender: NSMenuItem) {
        defer { endDialog() }
        guard var store = storeForEdit(), let i = indexFor(sender, in: store) else { return }
        let a = store.accounts[i]
        let field = NSTextField(string: a.displayName)
        field.frame = NSRect(x: 0, y: 34, width: 300, height: 24)
        let popup = NSPopUpButton(frame: NSRect(x: 0, y: 0, width: 140, height: 26), pullsDown: false)
        for (ci, c) in palette.enumerated() {
            popup.addItem(withTitle: paletteNames[ci])
            popup.lastItem?.image = colorDot(c)
        }
        popup.selectItem(at: a.colorIndex)
        let box = NSView(frame: NSRect(x: 0, y: 0, width: 300, height: 60))
        box.addSubview(field)
        box.addSubview(popup)
        guard alert("이름·색상 바꾸기", "'이름 · 설명' 처럼 가운데 점으로 나누면 두 줄로 보여요.",
                    buttons: ["저장", "취소"], accessory: box) == .alertFirstButtonReturn else { return }
        let n = clean(field.stringValue)
        if !n.isEmpty && n != a.displayName {
            let parts = n.components(separatedBy: " · ")
            if parts.count >= 2 {
                store.accounts[i].issuer = clean(parts[0])
                store.accounts[i].name = clean(parts.dropFirst().joined(separator: " · "))
            } else {
                store.accounts[i].issuer = ""
                store.accounts[i].name = n
            }
        }
        if palette.indices.contains(popup.indexOfSelectedItem) { store.accounts[i].color = popup.indexOfSelectedItem }
        _ = commit(store)
    }

    @objc func moveUp(_ sender: NSMenuItem) {
        guard var store = storeForEdit(), let i = indexFor(sender, in: store), i > 0 else { return }
        store.accounts.swapAt(i, i - 1)
        if !commit(store) { endDialog() }
    }

    @objc func deleteAccount(_ sender: NSMenuItem) {
        defer { endDialog() }
        guard var store = storeForEdit(), let i = indexFor(sender, in: store) else { return }
        let a = store.accounts[i]
        guard alert("'\(a.displayName)'을(를) 삭제할까요?",
                    "삭제하면 다시 QR로 등록해야 해요. 폰의 구글 OTP에는 영향 없어요.",
                    buttons: ["삭제", "취소"]) == .alertFirstButtonReturn else { return }
        store.accounts.remove(at: i)
        _ = commit(store)
    }

    @objc func toggleLogin() {
        defer { endDialog() }
        guard NSApp.modalWindow == nil else { return }
        let svc = SMAppService.mainApp
        do {
            if svc.status == .enabled || svc.status == .requiresApproval {
                try svc.unregister()
            } else {
                try svc.register()
            }
            if svc.status == .requiresApproval,
               alert("로그인 항목 승인이 필요해요", "시스템 설정 → 일반 → 로그인 항목에서 'otp-menubar'를 켜 주세요.",
                     buttons: ["설정 열기", "나중에"]) == .alertFirstButtonReturn {
                SMAppService.openSystemSettingsLoginItems()
            }
        } catch {
            _ = alert("자동 실행 설정 실패",
                      "시스템 설정 → 일반 → 로그인 항목에서 직접 추가해 주세요.\n\(error.localizedDescription)")
        }
    }
}

final class FlippedView: NSView { override var isFlipped: Bool { true } }

// MARK: - 디자인 미리보기 (테스트 빌드 전용)

#if DEBUG
final class PreviewBackground: NSView {
    override var isFlipped: Bool { true }
    override func draw(_ dirtyRect: NSRect) {
        let dark = effectiveAppearance.bestMatch(from: [.darkAqua, .aqua]) == .darkAqua
        (dark ? NSColor(white: 0.19, alpha: 1) : NSColor(white: 0.95, alpha: 1)).setFill()
        NSBezierPath(roundedRect: bounds, xRadius: 12, yRadius: 12).fill()
    }
}

if args.count == 3 && args[1] == "--render-preview" {
    _ = NSApplication.shared
    let samples = [
        Account(name: "me@example.com", issuer: "Company VPN", secret: Data("12345678901234567890".utf8), color: 0),
        Account(name: "GitHub", issuer: "", secret: Data("abcdefghij0123456789".utf8), color: 1),
        Account(name: "someone.with.a.very.long.address@example.com", issuer: "Google", secret: Data("zyxwvutsrq9876543210".utf8), color: 4),
        Account(name: "학교 포털", issuer: "", secret: Data("qwertyuiop1234567890".utf8), color: 3),
    ]
    for (look, file) in [(NSAppearance.Name.darkAqua, "dark.png"), (NSAppearance.Name.aqua, "light.png")] {
        let w: CGFloat = 340
        let views = samples.enumerated().map { (i, a) -> OTPRowView in
            let r = OTPRowView(account: a, number: i + 1, width: w)
            r.isLast = i == samples.count - 1
            return r
        }
        views[0].previewHighlight = true
        views[1].state = .copied
        views[3].state = .waiting
        views[0].hideSeparator = true   // 아래 줄(복사됨)이 강조돼 있음
        views[2].hideSeparator = true
        let total = CGFloat(views.count) * OTPRowView.height + 40
        let bg = PreviewBackground(frame: NSRect(x: 0, y: 0, width: w, height: total))
        bg.appearance = NSAppearance(named: look)
        var y: CGFloat = 6
        for v in views { v.frame.origin = NSPoint(x: 0, y: y); bg.addSubview(v); y += OTPRowView.height }
        let info = NSTextField(labelWithString: "17초 남음 · 클릭 또는 숫자키로 복사")
        info.font = .menuFont(ofSize: 12)
        info.textColor = .secondaryLabelColor
        info.frame = NSRect(x: 14, y: y + 6, width: w - 28, height: 18)
        bg.addSubview(info)
        let rep = bg.bitmapImageRepForCachingDisplay(in: bg.bounds)!
        bg.cacheDisplay(in: bg.bounds, to: rep)
        try! rep.representation(using: .png, properties: [:])!.write(to: URL(fileURLWithPath: args[2] + "/" + file))
    }
    print("rendered")
    exit(0)
}
#endif

let app = NSApplication.shared
let delegate = AppDelegate()
app.delegate = delegate
app.setActivationPolicy(.accessory)
app.run()
