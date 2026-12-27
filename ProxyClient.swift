import AppKit
import CryptoKit
import IOKit
import SwiftUI
import SystemConfiguration

struct ProxyEndpoint: Codable,Equatable {
    var Scheme:String, Host:String, Port:Int, User:String, Password:String

    var endpointKey: String { "\(Scheme.lowercased())://\(Host.lowercased()):\(Port)" }

    // URLComponents' userinfo setters differ across Foundation versions for ':'.
    // Encode each credential as a single URI component on every supported macOS.
    static func credential(_ text: String) -> String {
        let safe = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~")
        return text.addingPercentEncoding(withAllowedCharacters: safe) ?? ""
    }

    private static func escapeUserinfoComponent(_ text: String) -> String {
        let bytes = Array(text.utf8)
        var out = ""
        out.reserveCapacity(bytes.count)
        let hex: (UInt8) -> Bool = { b in
            (b >= 48 && b <= 57) || (b >= 65 && b <= 70) || (b >= 97 && b <= 102)
        }
        let unreserved: (UInt8) -> Bool = { b in
            (b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122)
            || b == 45 || b == 46 || b == 95 || b == 126
        }
        var i = 0
        while i < bytes.count {
            let b = bytes[i]
            if b == 37, i + 2 < bytes.count, hex(bytes[i + 1]), hex(bytes[i + 2]) {
                out.append(Character(UnicodeScalar(b)))
                out.append(Character(UnicodeScalar(bytes[i + 1])))
                out.append(Character(UnicodeScalar(bytes[i + 2])))
                i += 3
                continue
            }
            if unreserved(b) {
                out.append(Character(UnicodeScalar(b)))
            } else {
                out.append(String(format: "%%%02X", b))
            }
            i += 1
        }
        return out
    }

    init(_ line:String, scheme:String) throws {
        let raw=line.trimmingCharacters(in:.whitespacesAndNewlines)
        var value=raw
        if !raw.contains("://") && !raw.hasPrefix("[") {
            let parts=raw.split(separator:":",maxSplits:3,omittingEmptySubsequences:false)
            if parts.count==4,
               !parts[0].contains("@"), !parts[0].contains("["), !parts[0].contains("/"),
               let port=Int(parts[1]), (1...65535).contains(port),
               (!raw.contains("@") || !parts[2].contains("@")) {
                let u = String(parts[2])
                let pw = String(parts[3])
                if u.isEmpty && !pw.isEmpty {
                    throw ProxyIssue("Укажите логин прокси вместе с паролем.")
                }
                var c=URLComponents()
                c.scheme=scheme;c.host=String(parts[0]);c.port=port
                if !u.isEmpty || !pw.isEmpty { c.percentEncodedUser=Self.credential(u) }
                if !pw.isEmpty { c.percentEncodedPassword=Self.credential(pw) }
                value=c.string ?? ""
            }
        }
        if !value.contains("://"){value=scheme+"://"+value}
        if let schemeRange = value.range(of: "://") {
            let protoPart = String(value[..<schemeRange.lowerBound])
            let remainder = String(value[schemeRange.upperBound...])
            if let atIdx = remainder.lastIndex(of: "@") {
                let userinfo = String(remainder[..<atIdx])
                let hostPort = String(remainder[remainder.index(after: atIdx)...])
                let encodedUserinfo: String
                if let colonIdx = userinfo.firstIndex(of: ":") {
                    let uPart = String(userinfo[..<colonIdx])
                    let pPart = String(userinfo[userinfo.index(after: colonIdx)...])
                    encodedUserinfo = Self.escapeUserinfoComponent(uPart) + ":" + Self.escapeUserinfoComponent(pPart)
                } else {
                    encodedUserinfo = Self.escapeUserinfoComponent(userinfo)
                }
                value = "\(protoPart)://\(encodedUserinfo)@\(hostPort)"
            }
        }
        guard raw.utf8.count<=4096, let c=URLComponents(string:value),let h=c.host,!h.isEmpty,
              let p=c.port,(1...65535).contains(p),let proto=c.scheme?.lowercased(),
              ["http","https","socks5","socks5h"].contains(proto),c.path.isEmpty || c.path=="/",
              c.query==nil,c.fragment==nil else {throw ProxyIssue("Вставьте строку логин:пароль@адрес:порт или адрес:порт:логин:пароль.")}
        let decodedUser = c.percentEncodedUser?.removingPercentEncoding ?? ""
        let decodedPass = c.percentEncodedPassword?.removingPercentEncoding ?? ""
        if decodedUser.isEmpty && !decodedPass.isEmpty {
            throw ProxyIssue("Укажите логин прокси вместе с паролем.")
        }
        Scheme=proto=="socks5h" ? "socks5":proto;Host=h.trimmingCharacters(in:CharacterSet(charactersIn:"[]"));Port=p;User=decodedUser;Password=decodedPass
    }
}
struct ProxyIssue:LocalizedError {
    let message:String
    init(_ message:String){self.message=message}
    var errorDescription:String? {message}
}

struct IndividualProxy: Codable {
    let Endpoint: ProxyEndpoint
    let Expected: String
}
struct ProxyPlan: Codable {
    let Common: ProxyEndpoint
    var Profiles: [String:IndividualProxy]
    var CommonPaused:Bool?=nil
    static func load(_ data:Data)throws -> ProxyPlan {
        let decoder=JSONDecoder()
        if let book=try? decoder.decode(ProxyLibrary.self,from:data) {
            if let current=book.entries.first(where:{$0.id==book.current}) {
                return current.plan
            }
            if let first=book.entries.first {
                return first.plan
            }
            throw ProxyIssue("Не найден выбранный профиль.")
        }
        if let legacy=try? decoder.decode(ProxyEndpoint.self,from:data) {return ProxyPlan(Common:legacy,Profiles:[:])}
        return try decoder.decode(ProxyPlan.self,from:data)
    }
}

struct SavedProxy:Codable,Identifiable {
    let id:UUID
    var plan:ProxyPlan
    var ip:String
    var country:String?=nil
    var endpointKey:String { plan.Common.endpointKey }
    var title:String {
        let ep=plan.Common
        let addr=ep.Host+":"+String(ep.Port)
        if let country, !country.isEmpty { return country+" · "+addr }
        return addr
    }
    var connectionLine:String {
        let ep=plan.Common
        if let built = try? ProxyInput(ep).connectionLine() {
            return built
        }
        var c=URLComponents()
        c.scheme=ep.Scheme
        c.percentEncodedHost = ep.Host.contains(":") ? "[\(ep.Host)]" : ep.Host
        c.port=ep.Port
        if !ep.User.isEmpty || !ep.Password.isEmpty { c.percentEncodedUser=ProxyEndpoint.credential(ep.User) }
        if !ep.Password.isEmpty { c.percentEncodedPassword=ProxyEndpoint.credential(ep.Password) }
        let bracketedHost = ep.Host.contains(":") ? "[\(ep.Host)]" : ep.Host
        return c.string ?? "\(ep.Scheme)://\(bracketedHost):\(ep.Port)"
    }
}
struct ProxyLibrary:Codable {
    var entries:[SavedProxy]
    var current:UUID?
    mutating func select(_ plan:ProxyPlan,ip:String,id:UUID?,country:String?=nil) {
        let index=id.flatMap{key in entries.firstIndex{$0.id==key}}
        if let index {
            entries[index].plan=plan;entries[index].ip=ip
            if let country, !country.isEmpty { entries[index].country=country }
            current=entries[index].id
        } else {
            let entry=SavedProxy(id:UUID(),plan:plan,ip:ip,country:country)
            entries.append(entry);current=entry.id
        }
    }
}
private struct ProxyMeasurement:Decodable {
    let IP:String,Country:String,Status:String
    var title:String {
        let country=Locale(identifier:"ru").localizedString(forRegionCode:Country) ?? Country
        switch Status {
        case "ok":return country.isEmpty ? IP : country+" · "+IP
        case "changed":return "IP изменился · "+IP
        case "inconsistent":return "Выходы различаются"
        default:return "Нет ответа"
        }
    }
}

struct PrecheckService: Codable, Equatable {
    let status: String
    let ip: String?
    let country: String?
    let detail: String?

    var isOK: Bool { status == "ok" }
}

struct ProxyPrecheckResult: Codable, Equatable {
    let status: String
    let ip: String?
    let country: String?
    let services: [String: PrecheckService]
    let elapsedMs: Int?

    var effectiveIP: String { ip ?? "" }
    var effectiveCountry: String { country ?? "" }

    var localizedCountry: String {
        let code = effectiveCountry.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !code.isEmpty else { return "" }
        if code.count == 2, let ru = Locale(identifier: "ru").localizedString(forRegionCode: code.uppercased()) {
            return ru
        }
        return code
    }

    var elapsedLabel: String {
        guard let ms = elapsedMs, ms > 0 else { return "" }
        if ms < 1000 { return "\(ms) мс" }
        return String(format: "%.1fс", Double(ms) / 1000.0)
    }

    func serviceResult(_ name: String) -> PrecheckService? {
        if let exact = services[name] { return exact }
        return services.first(where: { $0.key.caseInsensitiveCompare(name) == .orderedSame })?.value
    }

    var summary: String {
        var parts = [String]()
        if !localizedCountry.isEmpty {
            parts.append(localizedCountry)
        } else if !effectiveIP.isEmpty {
            parts.append(effectiveIP)
        }
        for svc in ProxyClient.services {
            if let item = serviceResult(svc) {
                let mark: String
                switch item.status {
                case "ok": mark = "✓"
                case "changed": mark = "!"
                default: mark = "✗"
                }
                parts.append("\(svc) \(mark)")
            }
        }
        if parts.isEmpty {
            return status == "ok" ? "Доступен" : "Нет ответа"
        }
        if !elapsedLabel.isEmpty {
            parts.append(elapsedLabel)
        }
        return parts.joined(separator: " · ")
    }

    var compactOverall: String {
        switch status {
        case "ok":
            return elapsedLabel.isEmpty ? "✓ Все 3 сервиса" : "✓ Все 3 сервиса · \(elapsedLabel)"
        case "partial":
            let parts = ProxyClient.services.compactMap { svc -> String? in
                guard let item = serviceResult(svc) else { return nil }
                let short = svc == "Antigravity" ? "AG" : svc
                let mark = item.status == "ok" ? "✓" : (item.status == "changed" ? "!" : "✕")
                return "\(short) \(mark)"
            }
            return parts.isEmpty ? "Частично доступен" : parts.joined(separator: " · ")
        default:
            if services.values.contains(where: { $0.status == "unsupported" }) {
                return effectiveCountry.isEmpty
                    ? "✕ Страна не поддерживается"
                    : "✕ Страна не поддерживается (\(effectiveCountry))"
            }
            if services.values.contains(where: { $0.status == "changed" }) {
                return "! Сменился IP"
            }
            if services.values.contains(where: { $0.status == "inconsistent" }) {
                return "! Выходы различаются"
            }
            if let detail = ProxyClient.services.compactMap({ serviceResult($0)?.detail }).first(where: { !$0.isEmpty }) {
                let cap = detail.prefix(1).uppercased() + detail.dropFirst()
                return "✕ \(cap)"
            }
            return "✕ Недоступен"
        }
    }

    func compactServiceStatus(_ service: String) -> String {
        guard let item = serviceResult(service) else { return "Не проверен" }
        switch item.status {
        case "ok":
            return elapsedLabel.isEmpty ? "✓ Доступен" : "✓ Доступен · \(elapsedLabel)"
        case "changed":
            return "! Сменился IP"
        case "inconsistent":
            return "! Выходы различаются"
        case "unsupported":
            return "✕ Страна не поддерживается"
        default:
            if let d = item.detail, !d.isEmpty {
                let cap = d.prefix(1).uppercased() + d.dropFirst()
                return "✕ \(cap)"
            }
            return "✕ Недоступен"
        }
    }

    func serviceStatusLabel(_ service: String) -> String {
        guard let item = serviceResult(service) else { return "Не проверен" }
        switch item.status {
        case "ok": return "\(service) ✓"
        case "changed": return "IP изменился"
        case "inconsistent": return "Выходы различаются"
        case "unsupported": return "Страна не поддерживается"
        default:
            if let d = item.detail, !d.isEmpty {
                return d.prefix(1).uppercased() + d.dropFirst()
            }
            return "Недоступен"
        }
    }
}

struct AvailableProxyItem: Identifiable {
    let id: String
    let savedEntry: SavedProxy?
    let purchased: StorePurchased?
    let endpoint: ProxyEndpoint
    let connectionLine: String
    let country: String
    let ip: String
    let expiresAt: String?

    var hostPort: String { "\(endpoint.Host):\(endpoint.Port)" }
    var schemeBadge: String { endpoint.Scheme.uppercased() }
    var primaryLabel: String { !country.isEmpty ? country : hostPort }
    var secondaryAddress: String {
        if !country.isEmpty {
            return !ip.isEmpty ? ip : endpoint.Host
        }
        return ""
    }
    var displayTitle: String {
        if !country.isEmpty { return "\(country) · \(hostPort)" }
        return hostPort
    }
    func matches(query: String) -> Bool {
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !q.isEmpty else { return true }
        return country.lowercased().contains(q)
            || hostPort.lowercased().contains(q)
            || ip.lowercased().contains(q)
            || schemeBadge.lowercased().contains(q)
    }
}

enum LocalVaultPaths {
    static func folder() throws -> URL {
        let dir: URL
        if let custom = ProcessInfo.processInfo.environment["AI_GUARD_VAULT_DIR"]?
            .trimmingCharacters(in: .whitespacesAndNewlines),
           !custom.isEmpty {
            dir = URL(fileURLWithPath: custom, isDirectory: true)
        } else {
            dir = FileManager.default.homeDirectoryForCurrentUser
                .appendingPathComponent("Library/Application Support/AI Exit Guard/vault", isDirectory: true)
        }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
        return dir
    }

    static func fileURL(for name: String) throws -> URL {
        try folder().appendingPathComponent("\(name).vault")
    }

    static func backupURL(for name: String) throws -> URL {
        try folder().appendingPathComponent("\(name).vault.bak")
    }
}

enum SystemRoute {
    static let pac="http://127.0.0.1:39178/guard.pac"
    static func owns(_ d:[String:Any])->Bool {
        (d["ProxyAutoConfigEnable"] as? NSNumber)?.boolValue==true && (d["ProxyAutoConfigURLString"] as? String)==pac
    }
    static func compatible(_ d:[String:Any]) -> Bool {
        if d["HTTPSProxy"] as? String=="127.0.0.1", d["HTTPSPort"] as? Int==39178,
           d["HTTPProxy"] as? String=="127.0.0.1", d["HTTPPort"] as? Int==39178,
           d["SupplementalMatchDomain"] != nil || d["__MATCH_DOMAIN__"] != nil {return true}
        for key in ["HTTPEnable","HTTPSEnable","SOCKSEnable","ProxyAutoDiscoveryEnable"] where (d[key] as? NSNumber)?.boolValue==true {return false}
        if (d["ProxyAutoConfigEnable"] as? NSNumber)?.boolValue==true && !owns(d){return false}
        for value in d.values {
            if let scoped=value as? [String:Any], !compatible(scoped){return false}
            if let group=value as? [[String:Any]],group.contains(where:{!compatible($0)}){return false}
        }
        return true
    }
    private static func changeViaHelper(enable:Bool) -> (handled:Bool, ok:Bool, error:String) {
        let conn = NSXPCConnection(machServiceName: guardServiceName, options: .privileged)
        conn.remoteObjectInterface = NSXPCInterface(with: GuardRuleControl.self)
        conn.resume()
        defer { conn.invalidate() }
        let sem = DispatchSemaphore(value: 0)
        let lock = NSLock()
        var handled = false
        var ok = false
        var errMsg = ""
        let proxy = conn.remoteObjectProxyWithErrorHandler { _ in
            sem.signal()
        } as? GuardRuleControl
        guard let proxy else { return (false, false, "") }
        proxy.setSystemProxy(enable) { success, message in
            lock.lock()
            handled = true
            ok = success
            errMsg = message
            lock.unlock()
            sem.signal()
        }
        _ = sem.wait(timeout: .now() + 8)
        lock.lock()
        let result = (handled, ok, errMsg)
        lock.unlock()
        return result
    }
    static func change(enable:Bool)throws {
        let helper = changeViaHelper(enable: enable)
        if helper.handled {
            if helper.ok { return }
            throw ProxyIssue(helper.error.isEmpty ? "Не удалось изменить настройки сети." : helper.error)
        }
        var auth:AuthorizationRef?
        guard AuthorizationCreate(nil,nil,[],&auth)==errAuthorizationSuccess,let auth else {throw ProxyIssue("macOS не выдала разрешение.")}
        defer{AuthorizationFree(auth,[])}
        guard let prefs=SCPreferencesCreateWithAuthorization(nil,"AI Exit Guard" as CFString,nil,auth),
              SCPreferencesLock(prefs,false) else {throw ProxyIssue("Не удалось получить доступ к настройкам сети.")}
        defer{SCPreferencesUnlock(prefs)}
        guard let set=SCNetworkSetCopyCurrent(prefs),let services=SCNetworkSetCopyServices(set) as? [SCNetworkService] else {throw ProxyIssue("Сетевые подключения не найдены.")}
        var originals=[(SCNetworkProtocol,CFDictionary?)]()
        for service in services {
            guard let iface=SCNetworkServiceGetInterface(service), let kind=SCNetworkInterfaceGetInterfaceType(iface) as String?,
                  let proto=SCNetworkServiceCopyProtocol(service,kSCNetworkProtocolTypeProxies) else {continue}
            let original=SCNetworkProtocolGetConfiguration(proto)
            var cfg=original as? [String:Any] ?? [:]
            if enable {
                guard SCNetworkServiceGetEnabled(service), ["Ethernet","IEEE80211","USB","Thunderbolt","VLAN","Bond"].contains(kind) else {continue}
                guard compatible(cfg), (cfg["ProxyAutoConfigURLString"] as? String ?? pac)==pac, cfg["ProxyAutoConfigJavaScript"]==nil else {throw ProxyIssue("В настройках сети уже задан другой прокси. Сохраните его настройки и выключите перед подключением Guard.")}
                cfg["ProxyAutoConfigURLString"]=pac;cfg["ProxyAutoConfigEnable"]=1
            } else {
                guard (cfg["ProxyAutoConfigURLString"] as? String)==pac else{continue}
                cfg.removeValue(forKey:"ProxyAutoConfigURLString");cfg.removeValue(forKey:"ProxyAutoConfigEnable")
            }
            guard SCNetworkProtocolSetConfiguration(proto,cfg as CFDictionary) else {throw ProxyIssue("macOS отклонила изменение маршрута.")}
            originals.append((proto,original))
        }
        if originals.isEmpty {if enable {throw ProxyIssue("Не найдено подключение Wi-Fi или Ethernet.")};return}
        guard SCPreferencesCommitChanges(prefs) else {throw ProxyIssue("macOS не сохранила настройки сети.")}
        if !SCPreferencesApplyChanges(prefs) {
            var restored=true
            for (proto,original) in originals {
                if !SCNetworkProtocolSetConfiguration(proto,original) {restored=false}
            }
            if !restored || !SCPreferencesCommitChanges(prefs) || !SCPreferencesApplyChanges(prefs) {
                throw ProxyIssue("Не удалось восстановить настройки. Проверьте автоматический прокси в настройках сети macOS.")
            }
            throw ProxyIssue("macOS отклонила новый маршрут. Предыдущие настройки восстановлены.")
        }
    }
}

enum LocalVault {
    private static let hardwareID: String = {
        let service = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOPlatformExpertDevice"))
        if service != 0 {
            defer { IOObjectRelease(service) }
            if let prop = IORegistryEntryCreateCFProperty(service, "IOPlatformUUID" as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue() as? String, !prop.isEmpty {
                return prop
            }
        }
        return Host.current().localizedName ?? "local-mac"
    }()

    private static func folder() throws -> URL {
        try LocalVaultPaths.folder()
    }

    private static func key(for name: String) -> SymmetricKey {
        let material = Data("local.aiexitguard.vault.v1|\(hardwareID)|\(NSUserName())|\(name)".utf8)
        return SymmetricKey(data: SHA256.hash(data: material))
    }

    private static func fileURL(for name: String) throws -> URL {
        try LocalVaultPaths.fileURL(for: name)
    }

    private static func backupURL(for name: String) throws -> URL {
        try LocalVaultPaths.backupURL(for: name)
    }

    private static func decrypt(_ combined: Data, name: String) throws -> Data {
        let box = try AES.GCM.SealedBox(combined: combined)
        return try AES.GCM.open(box, using: key(for: name))
    }

    private static func writeAtomicRestricted(_ data: Data, to url: URL) throws {
        let dir = url.deletingLastPathComponent()
        let tempURL = dir.appendingPathComponent(".\(url.lastPathComponent).\(UUID().uuidString).tmp")
        guard FileManager.default.createFile(
            atPath: tempURL.path,
            contents: data,
            attributes: [.posixPermissions: 0o600]
        ) else {
            throw ProxyIssue("Не удалось записать файл хранилища.")
        }
        do {
            try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: tempURL.path)
            if Darwin.rename(tempURL.path, url.path) != 0 {
                let code = errno
                try? FileManager.default.removeItem(at: tempURL)
                throw NSError(domain: NSPOSIXErrorDomain, code: Int(code))
            }
        } catch {
            try? FileManager.default.removeItem(at: tempURL)
            throw error
        }
    }

    static func save(_ data: Data, name: String) throws {
        let sealed = try AES.GCM.seal(data, using: key(for: name))
        guard let combined = sealed.combined else { throw ProxyIssue("Не удалось зашифровать данные.") }
        let url = try fileURL(for: name)
        let bakURL = try backupURL(for: name)
        let fm = FileManager.default
        if fm.fileExists(atPath: url.path) {
            if let existing = try? Data(contentsOf: url),
               (try? decrypt(existing, name: name)) != nil {
                try? writeAtomicRestricted(existing, to: bakURL)
            } else {
                let dir = url.deletingLastPathComponent()
                let ts = Int(Date().timeIntervalSince1970)
                var dst = dir.appendingPathComponent("\(name).vault.corrupt.\(ts)")
                if fm.fileExists(atPath: dst.path) {
                    dst = dir.appendingPathComponent("\(name).vault.corrupt.\(ts)-\(UUID().uuidString.prefix(6))")
                }
                try? fm.moveItem(at: url, to: dst)
            }
        }
        try writeAtomicRestricted(combined, to: url)
    }

    static func read(name: String) throws -> Data? {
        let url = try fileURL(for: name)
        let bakURL = try backupURL(for: name)
        let hasMain = FileManager.default.fileExists(atPath: url.path)
        let hasBak = FileManager.default.fileExists(atPath: bakURL.path)
        guard hasMain || hasBak else { return nil }
        var primaryError: Error?
        if hasMain {
            do {
                let combined = try Data(contentsOf: url)
                return try decrypt(combined, name: name)
            } catch {
                primaryError = error
            }
        }
        if hasBak {
            do {
                let combined = try Data(contentsOf: bakURL)
                let plaintext = try decrypt(combined, name: name)
                try? writeAtomicRestricted(combined, to: url)
                return plaintext
            } catch {
                if let primaryError { throw primaryError }
                throw error
            }
        }
        throw primaryError ?? ProxyIssue("Не удалось прочитать файл хранилища.")
    }

    static func clear(name: String) {
        if let url = try? fileURL(for: name) {
            try? FileManager.default.removeItem(at: url)
        }
        if let bakURL = try? backupURL(for: name) {
            try? FileManager.default.removeItem(at: bakURL)
        }
    }
}

enum ProxyVault {
    private static let vaultName = "proxy"
    static func save(_ data:Data)throws {
        do { try LocalVault.save(data, name: vaultName) }
        catch { throw ProxyIssue("Не удалось сохранить прокси в локальное хранилище.") }
    }
    static func readForUpdate()throws -> Data? {
        do { return try LocalVault.read(name: vaultName) }
        catch { throw ProxyIssue("Не удалось прочитать сохранённый прокси. Переподключите его в настройках.") }
    }
    static func read()->Data? {try? readForUpdate()}
    static func clear(){ LocalVault.clear(name: vaultName) }
}

final class ProxyClient:ObservableObject {
    static let services=["Claude","ChatGPT","Antigravity"]
    static func detectScheme(_ line: String, fallback: String = "http") -> String {
        let lower = line.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if lower.hasPrefix("https://") { return "https" }
        if lower.hasPrefix("http://") { return "http" }
        if lower.hasPrefix("socks5://") || lower.hasPrefix("socks5h://") { return "socks5" }
        return fallback
    }
    @Published private(set) var plan:ProxyPlan?
    @Published private(set) var leases=[String:Int64]()
    @Published var profileMessage=""
    @Published var copiedId:UUID?=nil
    @Published var copiedKey:String?=nil
    @Published var buyCountry="Нидерланды"
    @Published private(set) var vaultWarning=""
    @Published private(set) var prechecks=[String:ProxyPrecheckResult]()
    @Published private(set) var prechecking=Set<String>()
    private var precheckDates=[String:Date]()
    private func recordPrecheck(_ result: ProxyPrecheckResult, keys: [String]) {
        let now = Date()
        for k in keys where !k.isEmpty {
            prechecks[k] = result
            precheckDates[k] = now
        }
    }
    private func freshVerifiedPrecheckIP(for ep: ProxyEndpoint, service: String? = nil, pin: String? = nil, maxAge: TimeInterval = 60) -> String? {
        let key = ep.endpointKey
        guard let checkedAt = precheckDates[key],
              Date().timeIntervalSince(checkedAt) <= maxAge,
              let pre = prechecks[key] else { return nil }
        if let service, !service.isEmpty {
            guard let item = pre.serviceResult(service), item.status == "ok",
                  let ip = item.ip, !ip.isEmpty else { return nil }
            if let pin, !pin.isEmpty, ip != pin { return nil }
            return ip
        }
        guard pre.status == "ok" else { return nil }
        let ip = pre.effectiveIP
        guard !ip.isEmpty else { return nil }
        for svc in Self.services {
            guard let item = pre.serviceResult(svc), item.status == "ok", item.ip == ip else { return nil }
        }
        if let pin, !pin.isEmpty, ip != pin { return nil }
        return ip
    }
    var profileChanged:((String)->Void)?
    func expectedIP(_ service:String)->String {plan?.Profiles[service]?.Expected ?? expected}
    @Published private(set) var proxyOnly=false

    init() {
        refreshLibrary()
    }
    var ipProtectionEnabled: Bool {
        if ready { return !proxyOnly }
        return (defaults.object(forKey: "proxyOnly") as? Bool) == false
    }
    func setIPProtectionPreference(_ enabled: Bool) {
        guard !ready else { return }
        defaults.set(!enabled, forKey: "proxyOnly")
        objectWillChange.send()
    }
    func setProxyOnly(_ enabled:Bool,deadlines:[String:Int64])->Bool {
        guard ready, plan != nil, enabled != proxyOnly else{return false}
        var line="mode proxy-only"
        if !enabled {
            guard let data=try? JSONEncoder().encode(deadlines),
                  let payload=String(data:data,encoding:.utf8) else{return false}
            line="mode guarded "+payload
        }
        guard command(line,expect:"READY") else{return false}
        proxyOnly=enabled
        leases=enabled ? [:] : deadlines
        allowedUntil=leases.values.max() ?? 0
        UserDefaults.standard.set(enabled,forKey:"proxyOnly")
        return true
    }
    func isOpen(_ service:String,at now:Date=Date())->Bool {
        if plan?.CommonPaused==true && plan?.Profiles[service]==nil{return false}
        if proxyOnly {return ready}
        guard plan != nil else{return allowsTraffic(at:now)}
        return ready && Double(leases[service] ?? 0)>now.timeIntervalSince1970
    }
    let domainRoutes=KillSwitch()
    private let defaults=UserDefaults.standard
    var managesDomains:Bool {defaults.bool(forKey:"manageModelDomains")}
    var shouldReleaseDomainsOnQuit:Bool {
        managesDomains && defaults.bool(forKey:"proxyOnly") && DirectRouteLock.read() == .on
    }
    func releaseDomainsForQuit(_ completion:@escaping(Bool)->Void) {
        busy=true
        domainRoutes.apply(false) { ok in
            self.busy=false
            if !ok {self.message=self.domainRoutes.message}
            completion(ok)
        }
    }
    @Published private(set) var library=ProxyLibrary(entries:[],current:nil)
    @Published private(set) var observations=[UUID:String]()
    @Published private(set) var measuring=false
    private func setVaultWarning(_ text: String) {
        if Thread.isMainThread {
            vaultWarning = text
        } else {
            DispatchQueue.main.async { self.vaultWarning = text }
        }
    }
    private func loadLibrary(allowQuarantineIfNotReady: Bool = false)throws -> ProxyLibrary {
        let raw: Data?
        do {
            raw = try ProxyVault.readForUpdate()
        } catch {
            if ready { throw error }
            setVaultWarning("Не удалось расшифровать локальное хранилище прокси — выберите прокси ниже или восстановите покупки через Vectra ID.")
            if allowQuarantineIfNotReady {
                LocalVault.quarantineCorrupt(name: "proxy")
                return ProxyLibrary(entries: [], current: nil)
            }
            throw error
        }
        guard let raw else {
            if !savedIP.isEmpty {
                setVaultWarning("Локальный файл прокси отсутствует — выберите прокси ниже или восстановите покупки через Vectra ID.")
            }
            return ProxyLibrary(entries:[],current:nil)
        }
        if var book=try? JSONDecoder().decode(ProxyLibrary.self,from:raw){
            if !book.entries.isEmpty && !book.entries.contains(where:{$0.id==book.current}) {
                book.current = book.entries.first?.id
                try? ProxyVault.save(JSONEncoder().encode(book))
            }
            return book
        }
        if let legacyPlan = try? ProxyPlan.load(raw) {
            var book=ProxyLibrary(entries:[],current:nil)
            book.select(legacyPlan,ip:savedIP,id:nil)
            try ProxyVault.save(JSONEncoder().encode(book))
            return book
        }
        if ready {
            throw ProxyIssue("Файл хранилища прокси повреждён.")
        }
        setVaultWarning("Файл хранилища прокси повреждён — настройте прокси заново или восстановите покупки через Vectra ID.")
        if allowQuarantineIfNotReady {
            LocalVault.quarantineCorrupt(name: "proxy")
            return ProxyLibrary(entries: [], current: nil)
        }
        throw ProxyIssue("Файл хранилища прокси повреждён.")
    }
    func refreshLibrary(){
        do {
            library = try loadLibrary()
        } catch {
            if !ready {
                vaultWarning = error.localizedDescription
            }
            message = error.localizedDescription
        }
    }
    private func saveLibrary(_ book:ProxyLibrary)throws {
        try ProxyVault.save(JSONEncoder().encode(book))
        library=book
        setVaultWarning("")
    }
    private func persist(_ profile:ProxyPlan,ip:String,id:UUID?,country:String?=nil)throws {
        var book=try loadLibrary(allowQuarantineIfNotReady: !ready)
        book.select(profile,ip:ip,id:id,country:country)
        try saveLibrary(book)
    }
    func resetBrokenVault() {
        guard !busy else { return }
        stop()
        LocalVault.quarantineCorrupt(name: "proxy")
        ProxyVault.clear()
        defaults.removeObject(forKey: "proxyExpected")
        defaults.removeObject(forKey: "proxyPaused")
        defaults.removeObject(forKey: "restoreGuardPAC")
        expected = ""
        paused = false
        plan = nil
        vaultWarning = ""
        message = ""
        profileMessage = ""
        routeWarning = ""
        library = ProxyLibrary(entries: [], current: nil)
        observations = [:]
        replacing = true
        routeChanged?()
    }
    private func measure(_ ep:ProxyEndpoint,service:String,pin:String)throws -> ProxyMeasurement {
        struct Request:Encodable {let Endpoint:ProxyEndpoint,Service:String,Expected:String}
        let res = try runCommand("proxy-profile-check", JSONEncoder().encode(Request(Endpoint:ep,Service:service,Expected:pin)))
        guard !res.timedOut, res.status==0 else {
            throw ProxyIssue(res.timedOut ? "Превышено время проверки прокси." : "Прокси не ответил на проверку.")
        }
        return try JSONDecoder().decode(ProxyMeasurement.self,from:res.data)
    }
    private func runPrecheck(_ ep: ProxyEndpoint, expected: String = "", timeout: TimeInterval = 12) -> ProxyPrecheckResult {
        struct Request: Encodable {
            let Endpoint: ProxyEndpoint
            let Expected: String
        }
        let started = Date()
        if let payload = try? JSONEncoder().encode(Request(Endpoint: ep, Expected: expected)),
           let res = try? runCommand("proxy-precheck", payload, timeout: timeout) {
            if res.timedOut {
                let elapsed = Int(Date().timeIntervalSince(started) * 1000)
                let svcMap = Dictionary(uniqueKeysWithValues: Self.services.map {
                    ($0, PrecheckService(status: "fail", ip: nil, country: nil, detail: "Превышено время проверки"))
                })
                return ProxyPrecheckResult(
                    status: "fail",
                    ip: nil,
                    country: nil,
                    services: svcMap,
                    elapsedMs: elapsed
                )
            }
            if res.status == 0 {
                let lines = res.data.split(separator: 10)
                if let last = lines.last,
                   let decoded = try? JSONDecoder().decode(ProxyPrecheckResult.self, from: Data(last)),
                   (!decoded.services.isEmpty || !decoded.status.isEmpty) {
                    return decoded
                }
            }
        }
        // Fallback for mock/older binaries without `proxy-precheck`: probe services in parallel via `proxy-profile-check`.
        let group = DispatchGroup()
        let lock = NSLock()
        var svcMap = [String: PrecheckService]()
        var foundIP = ""
        var foundCountry = ""
        var okCount = 0
        for svc in Self.services {
            group.enter()
            DispatchQueue.global(qos: .userInitiated).async {
                defer { group.leave() }
                if let m = try? self.measure(ep, service: svc, pin: expected) {
                    let st = m.Status == "ok" ? "ok" : (m.Status == "changed" ? "changed" : (m.Status == "inconsistent" ? "inconsistent" : "fail"))
                    let item = PrecheckService(status: st, ip: m.IP.isEmpty ? nil : m.IP, country: m.Country.isEmpty ? nil : m.Country, detail: nil)
                    lock.lock()
                    svcMap[svc] = item
                    if st == "ok" { okCount += 1 }
                    if foundIP.isEmpty && !m.IP.isEmpty { foundIP = m.IP; foundCountry = m.Country }
                    lock.unlock()
                } else {
                    lock.lock()
                    svcMap[svc] = PrecheckService(status: "fail", ip: nil, country: nil, detail: "Нет ответа")
                    lock.unlock()
                }
            }
        }
        group.wait()
        let elapsed = Int(Date().timeIntervalSince(started) * 1000)
        let overall = okCount == Self.services.count ? "ok" : (okCount > 0 ? "partial" : "fail")
        return ProxyPrecheckResult(
            status: overall,
            ip: foundIP.isEmpty ? nil : foundIP,
            country: foundCountry.isEmpty ? nil : foundCountry,
            services: svcMap,
            elapsedMs: elapsed
        )
    }
    func precheck(line: String, scheme: String, key: String) {
        guard !prechecking.contains(key) else { return }
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        let detected = Self.detectScheme(trimmed, fallback: scheme)
        guard let ep = try? ProxyEndpoint(trimmed, scheme: detected) else {
            recordPrecheck(ProxyPrecheckResult(
                status: "fail", ip: nil, country: nil,
                services: [:], elapsedMs: 0
            ), keys: [key])
            return
        }
        prechecking.insert(key)
        DispatchQueue.global(qos: .userInitiated).async {
            let result = self.runPrecheck(ep, timeout: 12)
            let epKey = ep.endpointKey
            let timeStr = Date().formatted(date: .omitted, time: .shortened)
            DispatchQueue.main.async {
                self.prechecking.remove(key)
                self.recordPrecheck(result, keys: key == epKey ? [key] : [key, epKey])
                if let entry = self.library.entries.first(where: { $0.plan.Common.endpointKey == epKey }) {
                    self.observations[entry.id] = result.summary + " · " + timeStr
                }
            }
        }
    }
    func checkLibrary(store: StoreModel? = nil){
        guard !measuring else{return}
        let entries = library.entries
        var seenKeys = Set(entries.map { $0.plan.Common.endpointKey })
        var extraEndpoints = [(key: String, endpoint: ProxyEndpoint)]()
        if let purchases = store?.purchases {
            for p in purchases {
                guard let line = p.proxyLine?.trimmingCharacters(in: .whitespacesAndNewlines), !line.isEmpty else { continue }
                let scheme = Self.detectScheme(line, fallback: "socks5")
                guard let ep = try? ProxyEndpoint(line, scheme: scheme) else { continue }
                let k = ep.endpointKey
                if seenKeys.insert(k).inserted {
                    extraEndpoints.append((key: k, endpoint: ep))
                }
            }
        }
        guard !entries.isEmpty || !extraEndpoints.isEmpty else { return }
        measuring = true
        for entry in entries {
            prechecking.insert(entry.plan.Common.endpointKey)
        }
        for extra in extraEndpoints {
            prechecking.insert(extra.key)
        }
        DispatchQueue.global(qos:.utility).async {
            let group = DispatchGroup()
            for entry in entries {
                group.enter()
                DispatchQueue.global(qos: .utility).async {
                    defer { group.leave() }
                    let timeStr = Date().formatted(date:.omitted,time:.shortened)
                    let epKey = entry.plan.Common.endpointKey
                    if entry.plan.Profiles.isEmpty {
                        let pre = self.runPrecheck(entry.plan.Common, expected: entry.ip, timeout: 12)
                        let answer = pre.summary + " · " + timeStr
                        DispatchQueue.main.async {
                            self.prechecking.remove(epKey)
                            self.recordPrecheck(pre, keys: [epKey])
                            self.observations[entry.id] = answer
                        }
                    } else {
                        let svcGroup = DispatchGroup()
                        let lock = NSLock()
                        var perService = [String: String]()
                        var svcResults = [String: PrecheckService]()
                        var foundIP = ""
                        var foundCountry = ""
                        var okCount = 0
                        for service in Self.services {
                            let route = entry.plan.Profiles[service]
                            if route == nil && entry.plan.CommonPaused == true {
                                lock.lock()
                                perService[service] = service + " · общий на паузе"
                                lock.unlock()
                                continue
                            }
                            svcGroup.enter()
                            DispatchQueue.global(qos: .utility).async {
                                defer { svcGroup.leave() }
                                let ep = route?.Endpoint ?? entry.plan.Common
                                let pin = route?.Expected ?? entry.ip
                                if let m = try? self.measure(ep, service: service, pin: pin) {
                                    let st = m.Status == "ok" ? "ok" : (m.Status == "changed" ? "changed" : (m.Status == "inconsistent" ? "inconsistent" : "fail"))
                                    lock.lock()
                                    perService[service] = service + " · " + m.title
                                    svcResults[service] = PrecheckService(status: st, ip: m.IP.isEmpty ? nil : m.IP, country: m.Country.isEmpty ? nil : m.Country, detail: nil)
                                    if st == "ok" { okCount += 1 }
                                    if foundIP.isEmpty && !m.IP.isEmpty { foundIP = m.IP; foundCountry = m.Country }
                                    lock.unlock()
                                } else {
                                    lock.lock()
                                    perService[service] = service + " · Нет ответа"
                                    svcResults[service] = PrecheckService(status: "fail", ip: nil, country: nil, detail: "Нет ответа")
                                    lock.unlock()
                                }
                            }
                        }
                        svcGroup.wait()
                        let lines = Self.services.compactMap { perService[$0] }
                        let answer = lines.joined(separator: "\n") + " · " + timeStr
                        let overall = okCount == Self.services.count ? "ok" : (okCount > 0 ? "partial" : "fail")
                        let pre = ProxyPrecheckResult(
                            status: overall,
                            ip: foundIP.isEmpty ? nil : foundIP,
                            country: foundCountry.isEmpty ? nil : foundCountry,
                            services: svcResults,
                            elapsedMs: nil
                        )
                        DispatchQueue.main.async {
                            self.prechecking.remove(epKey)
                            if !svcResults.isEmpty { self.recordPrecheck(pre, keys: [epKey]) }
                            self.observations[entry.id] = answer
                        }
                    }
                }
            }
            for extra in extraEndpoints {
                group.enter()
                DispatchQueue.global(qos: .utility).async {
                    defer { group.leave() }
                    let pre = self.runPrecheck(extra.endpoint, timeout: 12)
                    DispatchQueue.main.async {
                        self.prechecking.remove(extra.key)
                        self.recordPrecheck(pre, keys: [extra.key])
                    }
                }
            }
            group.wait()
            DispatchQueue.main.async {self.measuring=false}
        }
    }
    func selectSaved(_ entry:SavedProxy){
        let profiles = ready ? (plan?.Profiles ?? [:]) : entry.plan.Profiles
        let targetPlan = ProxyPlan(Common: entry.plan.Common, Profiles: profiles, CommonPaused: nil)
        do {try activate(targetPlan,pin:entry.ip.isEmpty ? nil : entry.ip,id:entry.id,country:entry.country)}catch{message=error.localizedDescription}
    }
    @Published var replacing=false
    @Published private(set) var routeWarning=""
    @Published var busy=false
    @Published var ready=false
    @Published var message=""
    @Published private(set) var paused=UserDefaults.standard.bool(forKey:"proxyPaused")
    var savedIP:String {defaults.string(forKey:"proxyExpected") ?? ""}
    @Published var expected=UserDefaults.standard.bool(forKey:"proxyPaused") ? "" : UserDefaults.standard.string(forKey:"proxyExpected") ?? ""
    private var overlayRequested=false
    private var overlayStarting=false
    private var overlayStarted=false
    func applyTunnelRoute() {
        guard !managesDomains,!overlayStarting,!overlayStarted,ready,let server,server.isRunning,!overlayRequested,RuntimePAC.isTunnelPrimary() else{return}
        overlayRequested=true;overlayStarting=true
        RuntimePAC.activate(relay:server.processIdentifier){ [weak self] ok in
            guard let self=self, self.server===server else{return}
            self.overlayStarting=false;self.overlayStarted=ok
            if !ok {self.message="Разрешите настройку маршрута для Happ."}
            self.routeChanged?()
        }
    }
    @Published private(set) var allowedUntil: Int64 = 0
    func allowsTraffic(at date:Date = Date()) -> Bool {
        ready && (proxyOnly || Double(allowedUntil) > date.timeIntervalSince1970)
    }
    private var response: FileHandle?
    private var assessmentSpec: Data?

    func monitorInput(for process: Process) throws -> (Pipe, Data) {
        guard let assessmentSpec, ready else { throw ProxyIssue("Прокси недоступен.") }
        let pipe = Pipe()
        process.arguments = ["proxy-monitor"]
        process.standardInput = pipe
        return (pipe, assessmentSpec)
    }

    // Wait for the relay to close its live sockets before publishing a red verdict.
    func setLease(_ deadline: Int64) {
        guard !proxyOnly else{return}
        if plan != nil {
            guard deadline==0 else{return}
            if leases.values.contains(where:{$0 != 0}) { _ = command("0", expect:"CLOSED") }
            leases.removeAll();allowedUntil=0;return
        }
        guard deadline != allowedUntil else { return }
        if let reply=leaseReply(String(deadline), deadline:deadline) {
            allowedUntil = reply == "OPEN" ? deadline : 0
        }
    }

    private func command(_ line:String,expect:String)->Bool {
        acknowledgment(line,accept:[expect]) != nil
    }

    private func leaseReply(_ line:String,deadline:Int64)->String? {
        // The deadline can expire between computing the assessment and the
        // relay applying it. CLOSED is an authoritative reply for this route.
        acknowledgment(line,accept:deadline>0 ? ["OPEN","CLOSED"] : ["CLOSED"])
    }

    private static func pollReadable(fd: Int32, timeoutMs: Int32) -> Int32 {
        let deadline = Date().addingTimeInterval(Double(timeoutMs) / 1000.0)
        while true {
            let remainingMs = Int32(max(0, ceil(deadline.timeIntervalSinceNow * 1000.0)))
            var pfd = pollfd(fd: fd, events: Int16(POLLIN), revents: 0)
            let rc = poll(&pfd, 1, remainingMs)
            if rc < 0 && errno == EINTR {
                if Date() < deadline { continue }
                return 0
            }
            return rc
        }
    }

    private func acknowledgment(_ line:String,accept:Set<String>)->String? {
        guard let lifetime,let response,let server,server.isRunning else{return nil}
        do {
            try lifetime.fileHandleForWriting.write(contentsOf:Data((line+"\n").utf8))
            guard Self.pollReadable(fd: response.fileDescriptor, timeoutMs: 1500)>0,
                  let reply=String(data:response.availableData,encoding:.utf8),
                  reply.hasSuffix("\n"),accept.contains(String(reply.dropLast())) else {
                throw ProxyIssue("Прокси не подтвердил маршрут.")
            }
            return String(reply.dropLast())
        } catch {
            if server.isRunning {Darwin.kill(server.processIdentifier,SIGKILL);server.waitUntilExit()}
            ready=false;leases.removeAll();allowedUntil=0;message="Связь с локальным прокси прервалась."
            return nil
        }
    }
    func setServiceLease(_ service:String,_ deadline:Int64){
        guard !proxyOnly, (leases[service] ?? 0) != deadline else{return}
        if let reply=leaseReply(service+" "+String(deadline),deadline:deadline){
            leases[service]=reply=="OPEN" ? deadline : 0
            allowedUntil=leases.values.max() ?? 0
        }
    }
    func useCommon(_ service:String){
        guard !busy,var next=plan else{return}
        next.Profiles.removeValue(forKey:service)
        if next.Profiles.isEmpty && next.CommonPaused == true {
            disconnectAll()
            return
        }
        apply(next,service:service)
    }
    func useIndividual(_ service:String,line:String,scheme:String){
        guard !busy,let current=plan,Self.services.contains(service) else{return}
        do{
            let ep=try ProxyEndpoint(line,scheme:scheme)
            if let fastIP = freshVerifiedPrecheckIP(for: ep, service: service) {
                var next = current
                next.Profiles[service] = IndividualProxy(Endpoint: ep, Expected: fastIP)
                apply(next, service: service)
                return
            }
            var request=try JSONSerialization.jsonObject(with:JSONEncoder().encode(ep)) as! [String:Any]
            request["CheckService"]=service
            let payload=try JSONSerialization.data(withJSONObject:request)
            busy=true;profileMessage="Проверяем адрес для "+service+"…"
            DispatchQueue.global(qos:.utility).async {
                do {
                    let res = try self.runCommand("proxy-check", payload)
                    let answer=String(data:res.data,encoding:.utf8)?.trimmingCharacters(in:.whitespacesAndNewlines) ?? ""
                    DispatchQueue.main.async {
                        self.busy=false
                        guard !res.timedOut else { self.profileMessage="Превышено время проверки прокси."; return }
                        guard self.ready,res.status==0,!answer.isEmpty else{self.profileMessage=answer.isEmpty ? "Не удалось проверить прокси.":answer;return}
                        var next=current;next.Profiles[service]=IndividualProxy(Endpoint:ep,Expected:answer)
                        self.apply(next,service:service)
                    }
                } catch {
                    let reason=error.localizedDescription
                    DispatchQueue.main.async { self.busy=false; self.profileMessage=reason }
                }
            }
        }catch{profileMessage=error.localizedDescription}
    }
    private func apply(_ next:ProxyPlan,service:String){
        do{
            guard ready else{throw ProxyIssue("Подключите общий прокси.")}
            let data=try JSONEncoder().encode(next)
            setServiceLease(service,0)
            try persist(next,ip:expected,id:try loadLibrary().current)
            assessmentSpec=data
            guard command("config "+String(decoding:data,as:UTF8.self),expect:"READY") else{throw ProxyIssue("Настройки сохранены. Guard восстановит подключение.")}
            assessmentSpec=data;plan=next;profileMessage="Маршрут сохранён.";profileChanged?(service)
        }catch{profileMessage=error.localizedDescription}
    }
    private var server:Process?
    private var reconnect:DispatchWorkItem?
    private var reconnectDelay:TimeInterval=1
    private var lastRelayStart=Date.distantPast
    private func retryRelay(_ data:Data) {
        guard reconnect==nil,server==nil,!expected.isEmpty else{return}
        let wait=reconnectDelay
        reconnectDelay=min(60,wait*2)
        message="Прокси остановился. Повторяем подключение через "+String(Int(wait))+" с."
        let work=DispatchWorkItem { [weak self] in
            guard let self=self else{return}
            self.reconnect=nil
            guard self.server==nil,!self.expected.isEmpty else{return}
            do {
                try self.relay(data)
                self.finishRestore()
            } catch {self.retryRelay(data)}
        }
        reconnect=work
        DispatchQueue.main.asyncAfter(deadline:.now()+wait,execute:work)
    }
    private var lifetime:Pipe?
    private var activityFolder:URL?
    var activitySocket:String? { activityFolder?.appendingPathComponent("flows").path }
    private func clearActivityFolder(){
        if let dir=activityFolder {try? FileManager.default.removeItem(at:dir)}
        activityFolder=nil
    }
    var routeChanged:(()->Void)?
    private func start(_ mode:String,_ payload:Data)throws ->(Process,Pipe,Pipe) {
        let p=Process(),input=Pipe(),output=Pipe()
        p.executableURL=Bundle.main.resourceURL!.appendingPathComponent("guard");p.arguments=[mode]
        if mode=="proxy-serve",let path=activitySocket {
            var env=ProcessInfo.processInfo.environment;env["AI_GUARD_ACTIVITY_SOCKET"]=path;p.environment=env
        }
        p.standardInput=input;p.standardOutput=output;p.standardError=FileHandle.nullDevice
        try p.run();try input.fileHandleForWriting.write(contentsOf:payload+Data([10]))
        if mode != "proxy-serve"{try? input.fileHandleForWriting.close()}
        return (p,input,output)
    }
    private func runCommand(_ mode:String,_ payload:Data,timeout:TimeInterval=20)throws ->(data:Data,status:Int32,timedOut:Bool) {
        let p=Process(),input=Pipe(),output=Pipe()
        p.executableURL=Bundle.main.resourceURL!.appendingPathComponent("guard")
        p.arguments=[mode]
        p.standardInput=input
        p.standardOutput=output
        p.standardError=FileHandle.nullDevice
        let done=DispatchSemaphore(value:0)
        p.terminationHandler={ _ in done.signal() }
        try p.run()
        let readGroup=DispatchGroup()
        let dataLock=NSLock()
        var collected=Data()
        readGroup.enter()
        DispatchQueue.global(qos:.utility).async {
            let chunk=output.fileHandleForReading.readDataToEndOfFile()
            try? output.fileHandleForReading.close()
            dataLock.lock()
            collected=chunk
            dataLock.unlock()
            readGroup.leave()
        }
        try? input.fileHandleForWriting.write(contentsOf:payload+Data([10]))
        try? input.fileHandleForWriting.close()
        var timedOut=false
        if done.wait(timeout:.now()+timeout) == .timedOut {
            timedOut=true
            if p.isRunning {
                p.terminate()
                if done.wait(timeout:.now()+1) == .timedOut && p.isRunning {
                    Darwin.kill(p.processIdentifier,SIGKILL)
                    _ = done.wait(timeout:.now()+1)
                }
            }
        }
        _ = readGroup.wait(timeout:.now()+2)
        dataLock.lock()
        let finalData=collected
        dataLock.unlock()
        return (finalData, timedOut ? -1 : p.terminationStatus, timedOut)
    }
    func relay(_ data:Data)throws {
        plan=try? JSONDecoder().decode(ProxyPlan.self,from:data); leases.removeAll()
        clearActivityFolder()
        let dir=URL(fileURLWithPath:"/private/tmp",isDirectory:true).appendingPathComponent("aeg-"+UUID().uuidString)
        if (try? FileManager.default.createDirectory(at:dir,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])) != nil {activityFolder=dir}
        var started=false
        defer {if !started {clearActivityFolder()}}
        let (p,input,output)=try start("proxy-serve",data)
        guard Self.pollReadable(fd: output.fileHandleForReading.fileDescriptor, timeoutMs: 3000)>0,
              String(data:output.fileHandleForReading.availableData,encoding:.utf8)=="READY\n" else {
            try? input.fileHandleForWriting.close()
            if p.isRunning {p.terminate()}
            throw ProxyIssue("Локальный прокси не запустился.")
        }
        lifetime=input;response=output.fileHandleForReading;assessmentSpec=data;allowedUntil=0;server=p;started=true
        proxyOnly=false
        if plan != nil && UserDefaults.standard.bool(forKey:"proxyOnly") {
            guard command("mode proxy-only",expect:"READY") else {stop();throw ProxyIssue("Режим прокси не подтверждён.")}
            proxyOnly=true
        }
        lastRelayStart=Date()
        p.terminationHandler={ [weak self] proc in DispatchQueue.main.async {
            guard let self=self,self.server===proc else{return}
            let saved=self.assessmentSpec ?? data
            if Date().timeIntervalSince(self.lastRelayStart)>90 {self.reconnectDelay=1}
            self.stop()
            self.routeChanged?()
            self.retryRelay(saved)
        }}
    }
    private func stop() {
        reconnect?.cancel();reconnect=nil
        setLease(0)
        allowedUntil=0;leases.removeAll();proxyOnly=false
        assessmentSpec=nil;response=nil
        overlayRequested=false;overlayStarting=false;overlayStarted=false
        let running=server;server=nil
        try? lifetime?.fileHandleForWriting.close();lifetime=nil
        if let running,running.isRunning {running.terminate()}
        clearActivityFolder()
        ready=false
    }
    func restore(){
        guard !expected.isEmpty else{
            refreshLibrary()
            return
        }
        do {
            guard let stored = try ProxyVault.readForUpdate() else {
                let warn = "Сохранённый прокси не найден. Выберите прокси или восстановите через Vectra ID."
                vaultWarning = warn
                message = warn
                refreshLibrary()
                return
            }
            let data = try JSONEncoder().encode(ProxyPlan.load(stored))
            vaultWarning = ""
            refreshLibrary()
            do {try relay(data)} catch {retryRelay(data);return}
            finishRestore()
        }
        catch {
            vaultWarning = error.localizedDescription
            message = error.localizedDescription
        }
    }
    private func syncFilter(connected:Bool)throws {
        let home=FileManager.default.homeDirectoryForCurrentUser
        let managed=home.appendingPathComponent("Library/LaunchAgents/local.aiexitguard.filter.plist")
        let paused=home.appendingPathComponent("Library/Application Support/AI Exit Guard/paused-filter.plist")
        guard FileManager.default.fileExists(atPath:managed.path) || FileManager.default.fileExists(atPath:paused.path) else{return}
        let build=Bundle.main.object(forInfoDictionaryKey:"CFBundleVersion") as? String ?? ""
        let update=connected && defaults.string(forKey:"filterProfileBuild") != build
        let task=Process()
        let errPipe=Pipe()
        task.executableURL=Bundle.main.resourceURL!.appendingPathComponent("guard")
        task.arguments=[connected ? (update ? "filter-refresh" : "filter-resume") : "filter-pause"]
        task.standardOutput=FileHandle.nullDevice;task.standardError=errPipe
        let done=DispatchSemaphore(value:0)
        task.terminationHandler={ _ in done.signal() }
        try task.run()
        let errGroup=DispatchGroup()
        let errLock=NSLock()
        var errData=Data()
        errGroup.enter()
        DispatchQueue.global(qos:.utility).async {
            let chunk=errPipe.fileHandleForReading.readDataToEndOfFile()
            try? errPipe.fileHandleForReading.close()
            errLock.lock()
            errData=chunk
            errLock.unlock()
            errGroup.leave()
        }
        if done.wait(timeout:.now()+20) == .timedOut {
            if task.isRunning {
                task.terminate()
                if done.wait(timeout:.now()+1) == .timedOut && task.isRunning {
                    Darwin.kill(task.processIdentifier,SIGKILL)
                    _ = done.wait(timeout:.now()+1)
                }
            }
            _ = errGroup.wait(timeout:.now()+2)
            throw ProxyIssue("Превышено время переключения системного фильтра Guard.")
        }
        _ = errGroup.wait(timeout:.now()+2)
        errLock.lock()
        let capturedErr=errData
        errLock.unlock()
        guard task.terminationStatus==0 else {
            let detail=String(data:capturedErr,encoding:.utf8)?.trimmingCharacters(in:.whitespacesAndNewlines) ?? ""
            throw ProxyIssue(detail.isEmpty ? "Не удалось переключить системный фильтр Guard." : detail)
        }
        if update {defaults.set(build,forKey:"filterProfileBuild")}
    }
    private func finishRestore() {
        ready=true;routeWarning="";message=""
        restoreSavedPAC()
        DispatchQueue.global(qos:.utility).async { [weak self] in
            guard let self else { return }
            do {
                try self.syncFilter(connected:true)
            } catch {
                let reason = error.localizedDescription
                DispatchQueue.main.async {
                    if self.ready { self.routeWarning = reason }
                }
            }
        }
        if managesDomains && DirectRouteLock.read() != .on {
            busy=true
            domainRoutes.apply(true) { ok in
                self.busy=false
                if !ok {self.routeWarning=self.domainRoutes.message}
                self.routeChanged?()
            }
        } else {routeChanged?()}
    }
    private func restoreSavedPAC() {
        guard UserDefaults.standard.bool(forKey:"restoreGuardPAC") else{return}
        do {try SystemRoute.change(enable:true);UserDefaults.standard.removeObject(forKey:"restoreGuardPAC")}
        catch {message=error.localizedDescription}
    }
    func connect(_ line:String,_ scheme:String) {
        let detected = Self.detectScheme(line, fallback: scheme)
        do {
            let ep = try ProxyEndpoint(line, scheme: detected)
            let activeProfiles = plan?.Profiles ?? [:]
            try activate(ProxyPlan(Common: ep, Profiles: activeProfiles, CommonPaused: nil), pin: nil)
        }
        catch {message=error.localizedDescription}
    }
    func useAsCommon(line: String, scheme: String, country: String? = nil, id: UUID? = nil) {
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        let detected = Self.detectScheme(trimmed, fallback: scheme)
        do {
            let ep = try ProxyEndpoint(trimmed, scheme: detected)
            let matchedId = id ?? library.entries.first(where: { $0.plan.Common.endpointKey == ep.endpointKey })?.id
            let existingCountry = matchedId.flatMap { mid in library.entries.first(where: { $0.id == mid })?.country }
            let resolvedCountry = (country?.isEmpty == false) ? country : existingCountry
            let activeProfiles = plan?.Profiles ?? [:]
            let next = ProxyPlan(Common: ep, Profiles: activeProfiles, CommonPaused: nil)
            try activate(next, pin: nil, id: matchedId, country: resolvedCountry)
        } catch {
            message = error.localizedDescription
        }
    }
    func useForService(_ service: String, line: String, scheme: String, country: String? = nil) {
        guard !busy, Self.services.contains(service) else { return }
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        let detected = Self.detectScheme(trimmed, fallback: scheme)
        if ready && plan != nil {
            useIndividual(service, line: trimmed, scheme: detected)
            return
        }
        do {
            let ep = try ProxyEndpoint(trimmed, scheme: detected)
            let matchedId = library.entries.first(where: { $0.plan.Common.endpointKey == ep.endpointKey })?.id
            let existingCountry = matchedId.flatMap { mid in library.entries.first(where: { $0.id == mid })?.country }
            let resolvedCountry = (country?.isEmpty == false) ? country : existingCountry
            let next = ProxyPlan(
                Common: ep,
                Profiles: [service: IndividualProxy(Endpoint: ep, Expected: "")],
                CommonPaused: true
            )
            profileMessage = "Проверяем адрес для \(service)…"
            try activate(next, pin: nil, id: matchedId, country: resolvedCountry)
        } catch {
            profileMessage = error.localizedDescription
            message = error.localizedDescription
        }
    }
    func resumeSaved(){
        guard paused,!busy else{return}
        do {
            guard let data=ProxyVault.read(),!savedIP.isEmpty else {throw ProxyIssue("Не удалось открыть сохранённый прокси.")}
            try activate(ProxyPlan.load(data),pin:savedIP,id:try loadLibrary().current)
        }catch{message=error.localizedDescription}
    }
    private func activate(_ profile:ProxyPlan,pin:String?,id:UUID?=nil,country:String?=nil)throws {
        guard !busy else{return}
        if !ready && !expected.isEmpty {
            reconnect?.cancel()
            reconnect = nil
            stop()
        }
        routeWarning=""
        let switching=ready
        let previousPlan=plan
        let fastCommonIP = profile.CommonPaused != true ? freshVerifiedPrecheckIP(for: profile.Common, pin: pin) : nil
        var fastProfileIPs = [String: String]()
        for (service, route) in profile.Profiles {
            if let ip = freshVerifiedPrecheckIP(for: route.Endpoint, service: service, pin: route.Expected) {
                fastProfileIPs[service] = ip
            }
        }
        do {
            _ = try JSONEncoder().encode(profile)
            busy=true;message="Проверяем выбранный прокси…"
            DispatchQueue.global(qos:.userInitiated).async {
                var updatedProfile = profile
                var measured = pin ?? ""
                do {
                    if profile.CommonPaused != true && profile.Profiles.isEmpty && !switching {
                        if let fastCommonIP {
                            measured = fastCommonIP
                        } else {
                            let res=try self.runCommand("proxy-check",JSONEncoder().encode(profile.Common))
                            let value=String(data:res.data,encoding:.utf8)?.trimmingCharacters(in:.whitespacesAndNewlines) ?? ""
                            guard !res.timedOut else { throw ProxyIssue("Превышено время проверки прокси.") }
                            guard res.status==0,!value.isEmpty else{throw ProxyIssue(value.isEmpty ? "Проверка не завершилась." : value)}
                            measured=value
                        }
                    } else {
                        let group = DispatchGroup()
                        let lock = NSLock()
                        var firstError: Error?
                        var commonIPs = [String]()
                        var resolvedProfiles = [String: IndividualProxy]()

                        func recordError(_ err: Error) {
                            lock.lock()
                            if firstError == nil { firstError = err }
                            lock.unlock()
                        }

                        if profile.CommonPaused != true {
                            if let fastCommonIP {
                                commonIPs.append(fastCommonIP)
                            } else {
                                let commonServices = switching ? [] : Self.services.filter { profile.Profiles[$0] == nil }
                                if switching || commonServices.isEmpty {
                                    // Fast hot-switch OR all 3 services have individual profiles:
                                    // verify the Common endpoint once so `measured` is populated.
                                    group.enter()
                                    DispatchQueue.global(qos: .userInitiated).async {
                                        defer { group.leave() }
                                        do {
                                            let r = try self.measure(profile.Common, service: "", pin: pin ?? "")
                                            if r.Status == "changed" {
                                                recordError(ProxyIssue("Выходной IP изменился. Для подключения нового адреса настройте прокси заново."))
                                                return
                                            }
                                            guard r.Status == "ok", !r.IP.isEmpty else {
                                                recordError(ProxyIssue("Не подтверждён общий выход прокси."))
                                                return
                                            }
                                            lock.lock()
                                            commonIPs.append(r.IP)
                                            lock.unlock()
                                        } catch {
                                            recordError(error)
                                        }
                                    }
                                } else {
                                    for service in commonServices {
                                        group.enter()
                                        DispatchQueue.global(qos: .userInitiated).async {
                                            defer { group.leave() }
                                            do {
                                                let r = try self.measure(profile.Common, service: service, pin: pin ?? "")
                                                if r.Status == "changed" {
                                                    recordError(ProxyIssue("Выходной IP изменился. Для подключения нового адреса настройте прокси заново."))
                                                    return
                                                }
                                                guard r.Status == "ok", !r.IP.isEmpty else {
                                                    recordError(ProxyIssue("Не подтверждён общий выход для \(service)."))
                                                    return
                                                }
                                                lock.lock()
                                                commonIPs.append(r.IP)
                                                lock.unlock()
                                            } catch {
                                                recordError(error)
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        for (service, route) in profile.Profiles {
                            if switching,
                               let prev = previousPlan?.Profiles[service],
                               prev.Endpoint == route.Endpoint,
                               !route.Expected.isEmpty,
                               prev.Expected == route.Expected {
                                continue
                            }
                            if let fastIP = fastProfileIPs[service] {
                                if route.Expected.isEmpty {
                                    lock.lock()
                                    resolvedProfiles[service] = IndividualProxy(Endpoint: route.Endpoint, Expected: fastIP)
                                    lock.unlock()
                                }
                                continue
                            }
                            group.enter()
                            DispatchQueue.global(qos: .userInitiated).async {
                                defer { group.leave() }
                                do {
                                    let r = try self.measure(route.Endpoint, service: service, pin: route.Expected)
                                    guard r.Status == "ok", !r.IP.isEmpty else {
                                        recordError(ProxyIssue("Не подтверждён отдельный выход для \(service)."))
                                        return
                                    }
                                    if route.Expected.isEmpty {
                                        lock.lock()
                                        resolvedProfiles[service] = IndividualProxy(Endpoint: route.Endpoint, Expected: r.IP)
                                        lock.unlock()
                                    }
                                } catch {
                                    recordError(error)
                                }
                            }
                        }

                        group.wait()
                        if let firstError { throw firstError }
                        for (svc, resolved) in resolvedProfiles {
                            updatedProfile.Profiles[svc] = resolved
                        }
                        if profile.CommonPaused != true {
                            if let firstIP = commonIPs.first {
                                if commonIPs.contains(where: { $0 != firstIP }) {
                                    throw ProxyIssue("Выходы общего прокси различаются между сервисами.")
                                }
                                measured = firstIP
                            }
                        }
                        if updatedProfile.CommonPaused == true && measured.isEmpty {
                            if let firstIndivIP = Self.services.compactMap({ updatedProfile.Profiles[$0]?.Expected }).first(where: { !$0.isEmpty }) {
                                measured = firstIndivIP
                            }
                        }
                    }
                    guard !measured.isEmpty else{throw ProxyIssue("Профиль не содержит закреплённого выхода.")}
                }catch{
                    let reason=error.localizedDescription
                    DispatchQueue.main.async{
                        self.busy=false
                        self.message=reason
                        if profile.CommonPaused == true { self.profileMessage = reason }
                    }
                    return
                }
                let finalProfile = updatedProfile
                let result = measured
                let savedData: Data
                do {
                    savedData = try JSONEncoder().encode(finalProfile)
                } catch {
                    let reason = error.localizedDescription
                    DispatchQueue.main.async { self.busy = false; self.message = reason }
                    return
                }
                DispatchQueue.main.async {
                    do {
                        if let pin, !pin.isEmpty, pin != result {
                            self.busy=false;self.message="Выходной IP изменился. Для подключения нового адреса настройте прокси заново.";return
                        }
                        if switching {
                            guard self.ready else{throw ProxyIssue("Текущий прокси восстанавливается. Повторите переключение.")}
                            try self.switchRunning(finalProfile,data:savedData,ip:result,id:id,country:country)
                            self.busy=false;self.replacing=false;self.vaultWarning="";self.message="Прокси переключён."
                            self.profileChanged?("Common");return
                        }
                        if self.defaults.object(forKey:"proxyOnly") == nil {self.defaults.set(true,forKey:"proxyOnly")}
                        try self.persist(finalProfile,ip:result,id:id,country:country)
                        self.defaults.set(result,forKey:"proxyExpected")
                        self.paused=true;self.defaults.set(true,forKey:"proxyPaused")
                        try self.relay(savedData)
                        try SystemRoute.change(enable:true)
                        self.expected=result
                        let alreadyOn = [DirectRouteLock.State.on, .needsUpgrade].contains(DirectRouteLock.read())
                        self.domainRoutes.apply(true) { ok in
                            self.busy=false
                            guard ok else {
                                let reason=self.domainRoutes.message
                                self.finishDisconnect(rollback: true)
                                self.routeWarning=reason
                                return
                            }
                            if !alreadyOn {self.defaults.set(true,forKey:"manageModelDomains")}
                            self.replacing=false;self.paused=false;self.defaults.removeObject(forKey:"proxyPaused");self.routeWarning="";self.vaultWarning=""
                            DispatchQueue.global(qos:.utility).async { [weak proxy = self] in
                                guard let proxy else { return }
                                do {
                                    try proxy.syncFilter(connected:true)
                                } catch {
                                    let reason = error.localizedDescription
                                    DispatchQueue.main.async {
                                        if proxy.ready { proxy.routeWarning = reason }
                                    }
                                }
                            }
                            self.ready=self.server?.isRunning == true
                            self.message=self.ready ? "Прокси подключён." : "Восстанавливаем подключение…"
                            if self.ready && finalProfile.CommonPaused == true {
                                self.profileMessage = "Маршрут сохранён."
                            }
                            self.routeChanged?()
                        }
                    } catch {
                        self.busy=false
                        if !switching {
                            self.stop()
                            self.plan=nil
                            self.expected=""
                            self.paused=false
                            self.defaults.removeObject(forKey:"proxyPaused")
                        }
                        self.message=error.localizedDescription
                        if finalProfile.CommonPaused == true { self.profileMessage = error.localizedDescription }
                    }
                }
            }
        } catch {message=error.localizedDescription}
    }
    private func switchRunning(_ next:ProxyPlan,data:Data,ip:String,id:UUID?,country:String?=nil)throws {
        guard let previous=assessmentSpec,let old=plan else{throw ProxyIssue("Текущий прокси восстанавливается.")}
        var book=try loadLibrary()
        book.select(next,ip:ip,id:id,country:country)
        guard command("config "+String(decoding:data,as:UTF8.self),expect:"READY") else {
            stop();retryRelay(previous);throw ProxyIssue("Guard восстанавливает предыдущий маршрут.")
        }
        do {try saveLibrary(book)}
        catch {
            if !command("config "+String(decoding:previous,as:UTF8.self),expect:"READY"){stop();retryRelay(previous)}
            throw error
        }
        for service in Self.services {
            let before=old.Profiles[service],after=next.Profiles[service]
            let changed = (before?.Endpoint ?? old.Common) != (after?.Endpoint ?? next.Common)
                || (before?.Expected ?? expected) != (after?.Expected ?? ip)
                || (before==nil && old.CommonPaused==true) != (after==nil && next.CommonPaused==true)
            if changed {setServiceLease(service,0);leases.removeValue(forKey:service)}
        }
        allowedUntil=leases.values.max() ?? 0
        plan=next;assessmentSpec=data;expected=ip;defaults.set(ip,forKey:"proxyExpected")
    }
    func setCommonPaused(_ value:Bool){
        guard !busy,ready,var next=plan,!next.Profiles.isEmpty else{return}
        next.CommonPaused=value
        if !value {
            do {try activate(next,pin:expected,id:try loadLibrary().current)}
            catch {message=error.localizedDescription}
            return
        }
        do {
            let data=try JSONEncoder().encode(next)
            try switchRunning(next,data:data,ip:expected,id:try loadLibrary().current)
            message="Общий прокси на паузе. Отдельные маршруты подключены.";profileChanged?("Common")
        }catch{message=error.localizedDescription}
    }
    func disconnect(){
        guard !busy else{return}
        if let plan,!plan.Profiles.isEmpty {setCommonPaused(true);return}
        disconnectAll()
    }
    func disconnectAll(){
        guard !busy else{return}
        if managesDomains && DirectRouteLock.read() != .off {
            busy=true
            domainRoutes.apply(false) { ok in
                self.busy=false
                if ok {self.finishDisconnect()} else {self.message=self.domainRoutes.message}
            }
        } else {finishDisconnect()}
    }
    private func finishDisconnect(rollback: Bool = false) {
        var disconnectError: Error?
        do { try syncFilter(connected: false) } catch { disconnectError = error }
        do { try SystemRoute.change(enable: false) } catch { if disconnectError == nil { disconnectError = error } }
        defaults.removeObject(forKey: "manageModelDomains")
        stop()
        plan = nil
        routeWarning = ""
        if rollback {
            paused = false
            defaults.removeObject(forKey: "proxyPaused")
        } else {
            paused = !savedIP.isEmpty
            defaults.set(paused, forKey: "proxyPaused")
        }
        defaults.removeObject(forKey: "restoreGuardPAC")
        expected = ""
        if let disconnectError {
            message = disconnectError.localizedDescription
        } else if !rollback {
            message = "Прокси отключён."
        }
        routeChanged?()
    }
    func prepareForQuit() -> Bool {
        guard !expected.isEmpty, DirectRouteLock.read() == .off else { return true }
        do {
            if defaults.bool(forKey:"proxyOnly") {try syncFilter(connected:false)}
            try SystemRoute.change(enable:false)
            UserDefaults.standard.set(true, forKey:"restoreGuardPAC")
            return true
        } catch { message=error.localizedDescription; return false }
    }
    func deleteSaved(_ entry:SavedProxy) {
        guard !busy else {return}
        do {
            var book = try loadLibrary()
            let wasCurrent = (book.current == entry.id)
            book.entries.removeAll { $0.id == entry.id }
            if wasCurrent { book.current = book.entries.first?.id }
            if book.entries.isEmpty {
                ProxyVault.clear()
                defaults.removeObject(forKey: "proxyExpected")
                defaults.removeObject(forKey: "proxyPaused")
            } else {
                try ProxyVault.save(try JSONEncoder().encode(book))
                if wasCurrent {
                    let nextIP = book.entries.first?.ip ?? ""
                    if nextIP.isEmpty {
                        defaults.removeObject(forKey: "proxyExpected")
                    } else {
                        defaults.set(nextIP, forKey: "proxyExpected")
                    }
                }
            }
            library = book
            observations.removeValue(forKey: entry.id)
            if ready && wasCurrent {
                disconnectAll()
            } else if book.entries.isEmpty && !ready {
                defaults.removeObject(forKey: "proxyPaused")
                paused = false
                expected = ""
                plan = nil
            } else if wasCurrent && !ready {
                if savedIP.isEmpty {
                    defaults.removeObject(forKey: "proxyPaused")
                    paused = false
                }
                expected = ""
            }
        } catch { message = error.localizedDescription }
    }
    func copySaved(_ entry:SavedProxy) {
        copyLine(entry.connectionLine)
    }
    func copyLine(_ line: String) {
        let pb = NSPasteboard.general
        pb.clearContents()
        let item = NSPasteboardItem()
        item.setString(line, forType: .string)
        item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.TransientType"))
        pb.writeObjects([item])
    }
    func syncPurchasedProxies(_ items: [StorePurchased], allowQuarantine: Bool = false) {
        let proxyItems = items.compactMap { item -> (StorePurchased, ProxyEndpoint)? in
            guard let line = item.proxyLine?.trimmingCharacters(in: .whitespacesAndNewlines), !line.isEmpty else {
                return nil
            }
            let detected = Self.detectScheme(line, fallback: "socks5")
            guard let ep = try? ProxyEndpoint(line, scheme: detected) else { return nil }
            return (item, ep)
        }
        guard !proxyItems.isEmpty else { return }
        let hadVaultWarning = !vaultWarning.isEmpty
        var quarantined = false
        var book: ProxyLibrary
        do {
            book = try loadLibrary(allowQuarantineIfNotReady: false)
        } catch {
            guard allowQuarantine && !ready else { return }
            LocalVault.quarantineCorrupt(name: "proxy")
            book = ProxyLibrary(entries: [], current: nil)
            quarantined = true
        }
        var changed = quarantined
        for (item, ep) in proxyItems {
            let epKey = ep.endpointKey
            let itemCountry = item.country?.trimmingCharacters(in: .whitespacesAndNewlines)
            if let idx = book.entries.firstIndex(where: { $0.plan.Common.endpointKey == epKey }) {
                if let itemCountry, !itemCountry.isEmpty, book.entries[idx].country != itemCountry {
                    book.entries[idx].country = itemCountry
                    changed = true
                }
                if book.entries[idx].plan.Common != ep {
                    let oldPlan = book.entries[idx].plan
                    book.entries[idx].plan = ProxyPlan(Common: ep, Profiles: oldPlan.Profiles, CommonPaused: oldPlan.CommonPaused)
                    changed = true
                }
            } else {
                let entry = SavedProxy(
                    id: UUID(),
                    plan: ProxyPlan(Common: ep, Profiles: [:]),
                    ip: "",
                    country: (itemCountry?.isEmpty == false) ? itemCountry : nil
                )
                book.entries.append(entry)
                changed = true
            }
        }
        guard changed || (allowQuarantine && hadVaultWarning) else { return }
        do {
            try saveLibrary(book)
        } catch {}
    }
    func availableProxies(store: StoreModel?) -> [AvailableProxyItem] {
        var result = [AvailableProxyItem]()
        var seen = Set<String>()
        let purchases = store?.purchases ?? []

        var purchaseByKey = [String: StorePurchased]()
        for p in purchases {
            guard let line = p.proxyLine?.trimmingCharacters(in: .whitespacesAndNewlines), !line.isEmpty else { continue }
            let scheme = Self.detectScheme(line, fallback: "socks5")
            if let ep = try? ProxyEndpoint(line, scheme: scheme) {
                let k = ep.endpointKey
                if purchaseByKey[k] == nil { purchaseByKey[k] = p }
            }
        }

        for entry in library.entries {
            let ep = entry.plan.Common
            let k = ep.endpointKey
            if seen.contains(k) { continue }
            seen.insert(k)
            let matchedPurchase = purchaseByKey[k]
            let country = (entry.country?.isEmpty == false ? entry.country! : nil)
                ?? (matchedPurchase?.country?.isEmpty == false ? matchedPurchase!.country! : nil)
                ?? prechecks[k]?.localizedCountry
                ?? ""
            result.append(AvailableProxyItem(
                id: k,
                savedEntry: entry,
                purchased: matchedPurchase,
                endpoint: ep,
                connectionLine: entry.connectionLine,
                country: country,
                ip: entry.ip,
                expiresAt: matchedPurchase?.expiresAt
            ))
        }

        for p in purchases {
            guard let line = p.proxyLine?.trimmingCharacters(in: .whitespacesAndNewlines), !line.isEmpty else { continue }
            let scheme = Self.detectScheme(line, fallback: "socks5")
            guard let ep = try? ProxyEndpoint(line, scheme: scheme) else { continue }
            let k = ep.endpointKey
            if seen.contains(k) { continue }
            seen.insert(k)
            result.append(AvailableProxyItem(
                id: k,
                savedEntry: nil,
                purchased: p,
                endpoint: ep,
                connectionLine: line,
                country: (p.country?.isEmpty == false ? p.country! : nil) ?? prechecks[k]?.localizedCountry ?? "",
                ip: "",
                expiresAt: p.expiresAt
            ))
        }
        return result
    }
    func isActiveAsCommon(_ ep: ProxyEndpoint) -> Bool {
        guard ready, let currentPlan = plan, currentPlan.CommonPaused != true else { return false }
        return currentPlan.Common.endpointKey == ep.endpointKey
            && currentPlan.Common.Scheme.lowercased() == ep.Scheme.lowercased()
    }
    func isAssigned(_ ep: ProxyEndpoint, to service: String) -> Bool {
        guard ready, let currentPlan = plan, let indiv = currentPlan.Profiles[service] else { return false }
        return indiv.Endpoint.endpointKey == ep.endpointKey
            && indiv.Endpoint.Scheme.lowercased() == ep.Scheme.lowercased()
    }
    func isLineActiveAsCommon(_ line: String) -> Bool {
        let scheme = Self.detectScheme(line, fallback: "socks5")
        guard let ep = try? ProxyEndpoint(line, scheme: scheme) else { return false }
        return isActiveAsCommon(ep)
    }
    func isLineAssigned(_ line: String, to service: String) -> Bool {
        let scheme = Self.detectScheme(line, fallback: "socks5")
        guard let ep = try? ProxyEndpoint(line, scheme: scheme) else { return false }
        return isAssigned(ep, to: service)
    }
    func assignedServices(for ep: ProxyEndpoint) -> [String] {
        guard ready, plan != nil else { return [] }
        return Self.services.filter { isAssigned(ep, to: $0) }
    }
    func replaceEndpoint(oldLine: String, newLine: String, scheme: String, country: String? = nil) {
        guard !busy else { return }
        let trimmedNew = newLine.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedNew.isEmpty else { return }
        let detectedNew = Self.detectScheme(trimmedNew, fallback: scheme)
        do {
            let newEp = try ProxyEndpoint(trimmedNew, scheme: detectedNew)
            let trimmedOld = oldLine.trimmingCharacters(in: .whitespacesAndNewlines)
            let oldEp: ProxyEndpoint? = trimmedOld.isEmpty ? nil : (try? ProxyEndpoint(trimmedOld, scheme: Self.detectScheme(trimmedOld, fallback: "socks5")))
            func matchesOld(_ candidate: ProxyEndpoint) -> Bool {
                guard let oldEp else { return false }
                return candidate.endpointKey == oldEp.endpointKey
                    && candidate.Scheme.lowercased() == oldEp.Scheme.lowercased()
            }

            let resolvedCountry = (country?.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty == false)
                ? country?.trimmingCharacters(in: .whitespacesAndNewlines)
                : nil

            var book = (try? loadLibrary(allowQuarantineIfNotReady: !ready)) ?? ProxyLibrary(entries: [], current: nil)
            var matchedEntryId: UUID? = nil
            var updatedEntries = [SavedProxy]()
            var seenKeys = Set<String>()
            for var entry in book.entries {
                var entryProfiles = entry.plan.Profiles
                for (svc, indiv) in entryProfiles {
                    if matchesOld(indiv.Endpoint) {
                        entryProfiles[svc] = IndividualProxy(Endpoint: newEp, Expected: indiv.Expected)
                    }
                }
                let commonMatchesOld = matchesOld(entry.plan.Common)
                let commonMatchesNew = entry.plan.Common.endpointKey == newEp.endpointKey
                if commonMatchesOld || commonMatchesNew {
                    entry.plan = ProxyPlan(Common: newEp, Profiles: entryProfiles, CommonPaused: entry.plan.CommonPaused)
                    if let resolvedCountry { entry.country = resolvedCountry }
                    if matchedEntryId == nil { matchedEntryId = entry.id }
                } else {
                    entry.plan = ProxyPlan(Common: entry.plan.Common, Profiles: entryProfiles, CommonPaused: entry.plan.CommonPaused)
                }
                let dedupKey = "\(entry.plan.Common.Scheme.lowercased())|\(entry.plan.Common.endpointKey)"
                if seenKeys.insert(dedupKey).inserted {
                    updatedEntries.append(entry)
                } else if book.current == entry.id, let keeper = matchedEntryId {
                    book.current = keeper
                }
            }
            if matchedEntryId == nil {
                let entry = SavedProxy(
                    id: UUID(),
                    plan: ProxyPlan(Common: newEp, Profiles: [:]),
                    ip: "",
                    country: resolvedCountry
                )
                updatedEntries.append(entry)
                matchedEntryId = entry.id
            }
            book.entries = updatedEntries
            if let cur = book.current, !book.entries.contains(where: { $0.id == cur }) {
                book.current = matchedEntryId ?? book.entries.first?.id
            }

            if ready, let currentPlan = plan {
                let commonMatched = matchesOld(currentPlan.Common)
                var nextProfiles = currentPlan.Profiles
                var profileMatched = false
                for svc in Self.services {
                    if let indiv = currentPlan.Profiles[svc], matchesOld(indiv.Endpoint) {
                        nextProfiles[svc] = IndividualProxy(Endpoint: newEp, Expected: "")
                        profileMatched = true
                    }
                }
                if commonMatched || profileMatched {
                    try saveLibrary(book)
                    let nextCommon = commonMatched ? newEp : currentPlan.Common
                    let nextPlan = ProxyPlan(Common: nextCommon, Profiles: nextProfiles, CommonPaused: currentPlan.CommonPaused)
                    let targetId = commonMatched ? (matchedEntryId ?? book.current) : book.current
                    let targetPin = commonMatched ? nil : (expected.isEmpty ? nil : expected)
                    let targetCountry = commonMatched ? resolvedCountry : nil
                    try activate(nextPlan, pin: targetPin, id: targetId, country: targetCountry)
                    return
                }
            }
            try saveLibrary(book)
        } catch {
            message = error.localizedDescription
        }
    }
    var activeCommonTitle: String {
        guard let currentPlan = plan, currentPlan.CommonPaused != true else { return "" }
        let ep = currentPlan.Common
        let country = library.entries.first(where: { $0.plan.Common.endpointKey == ep.endpointKey })?.country
            ?? prechecks[ep.endpointKey]?.localizedCountry
            ?? ""
        let ipOrHost = !expected.isEmpty ? expected : "\(ep.Host):\(ep.Port)"
        return country.isEmpty ? ipOrHost : "\(country) · \(ipOrHost)"
    }
    func activeIndividualSummaries() -> [(service: String, label: String)] {
        guard ready, let currentPlan = plan else { return [] }
        return Self.services.compactMap { svc in
            guard let indiv = currentPlan.Profiles[svc] else { return nil }
            let epKey = indiv.Endpoint.endpointKey
            let country = library.entries.first(where: { $0.plan.Common.endpointKey == epKey })?.country
                ?? prechecks[epKey]?.localizedCountry
                ?? ""
            let ip = !indiv.Expected.isEmpty ? indiv.Expected : "\(indiv.Endpoint.Host):\(indiv.Endpoint.Port)"
            let label = country.isEmpty ? ip : "\(country) · \(ip)"
            return (svc, label)
        }
    }
    func addPurchasedProxy(country:String, line:String, scheme:String="socks5", bindService:String?=nil) {
        guard !busy else { return }
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        let detectedScheme = Self.detectScheme(trimmed, fallback: scheme)
        if let svc = bindService, !svc.isEmpty, Self.services.contains(svc) {
            useForService(svc, line: trimmed, scheme: detectedScheme, country: country)
            return
        }
        useAsCommon(line: trimmed, scheme: detectedScheme, country: country)
    }
    func shutdown(){stop()}
}

extension LocalVault {
    static func quarantineCorrupt(name: String) {
        let ts = Int(Date().timeIntervalSince1970)
        if let dir = try? LocalVaultPaths.folder() {
            let fm = FileManager.default
            for suffix in ["vault", "vault.bak"] {
                let src = dir.appendingPathComponent("\(name).\(suffix)")
                guard fm.fileExists(atPath: src.path) else { continue }
                var dst = dir.appendingPathComponent("\(name).\(suffix).corrupt.\(ts)")
                if fm.fileExists(atPath: dst.path) {
                    dst = dir.appendingPathComponent("\(name).\(suffix).corrupt.\(ts)-\(UUID().uuidString.prefix(6))")
                }
                if (try? fm.moveItem(at: src, to: dst)) == nil {
                    try? fm.removeItem(at: src)
                }
            }
        }
        clear(name: name)
    }
}

struct ProxyInput {
    var scheme = "http"
    var address = ""
    var username = ""
    var password = ""

    init(_ endpoint: ProxyEndpoint? = nil) {
        guard let endpoint else { return }
        scheme = endpoint.Scheme
        address = (endpoint.Host.contains(":") ? "[\(endpoint.Host)]" : endpoint.Host) + ":\(endpoint.Port)"
        username = endpoint.User
        password = endpoint.Password
    }

    mutating func importLine(_ line: String) throws {
        self = try ProxyInput(ProxyEndpoint(line, scheme: scheme))
    }

    func connectionLine() throws -> String {
        let raw = address.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !raw.contains("://"), !raw.contains("@"),
              var url = URLComponents(string: scheme + "://" + raw),
              url.user == nil, url.password == nil else {
            throw ProxyIssue("Введите адрес и порт или вставьте строку прокси целиком.")
        }
        if username.isEmpty && !password.isEmpty {
            throw ProxyIssue("Укажите логин прокси вместе с паролем.")
        }
        if !username.isEmpty || !password.isEmpty { url.percentEncodedUser = ProxyEndpoint.credential(username) }
        if !password.isEmpty { url.percentEncodedPassword = ProxyEndpoint.credential(password) }
        guard let line = url.string else { throw ProxyIssue("Проверьте адрес прокси.") }
        _ = try ProxyEndpoint(line, scheme: scheme)
        return line
    }
}

struct ProxyPrecheckPillsView: View {
    let result: ProxyPrecheckResult
    var compact: Bool = false

    private func pillColors(for status: String) -> (accent: Color, ink: Color) {
        switch status {
        case "ok": return (VectraTheme.teal, VectraTheme.tealLight)
        case "changed", "inconsistent": return (VectraTheme.warning, VectraTheme.warningLight)
        default: return (VectraTheme.danger, VectraTheme.dangerText)
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            if !result.localizedCountry.isEmpty || !result.effectiveIP.isEmpty || !result.elapsedLabel.isEmpty {
                let meta = [result.localizedCountry, result.effectiveIP, result.elapsedLabel].filter { !$0.isEmpty }.joined(separator: " · ")
                Text(meta)
                    .font(VectraTheme.mono(compact ? 9.5 : 10, weight: .medium))
                    .foregroundStyle(VectraTheme.textMuted)
                    .lineLimit(1)
            }
            HStack(spacing: 4) {
                if result.services.isEmpty {
                    let c = pillColors(for: result.status)
                    Text(result.status == "ok" ? "Доступен ✓" : "Нет ответа ✗")
                        .font(VectraTheme.ui(compact ? 9.5 : 10, weight: .semibold))
                        .foregroundStyle(c.ink)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(c.accent.opacity(0.14), in: RoundedRectangle(cornerRadius: VectraTheme.radiusXs, style: .continuous))
                } else {
                    ForEach(ProxyClient.services, id: \.self) { svc in
                        if let item = result.serviceResult(svc) {
                            let c = pillColors(for: item.status)
                            let mark = item.status == "ok" ? "✓" : (item.status == "changed" ? "!" : "✗")
                            Text("\(svc) \(mark)")
                                .font(VectraTheme.ui(compact ? 9.5 : 10, weight: .semibold))
                                .foregroundStyle(c.ink)
                                .lineLimit(1)
                                .minimumScaleFactor(0.85)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(c.accent.opacity(0.14), in: RoundedRectangle(cornerRadius: VectraTheme.radiusXs, style: .continuous))
                                .overlay(RoundedRectangle(cornerRadius: VectraTheme.radiusXs, style: .continuous).strokeBorder(c.accent.opacity(0.32), lineWidth: 0.75))
                                .help(item.detail ?? "")
                        }
                    }
                }
            }
            if result.status != "ok",
               let reason = ProxyClient.services.compactMap({ result.serviceResult($0)?.detail }).first(where: { !$0.isEmpty }) {
                let cap = reason.prefix(1).uppercased() + reason.dropFirst()
                Text(cap)
                    .font(VectraTheme.ui(compact ? 9.5 : 10, weight: .medium))
                    .foregroundStyle(VectraTheme.dangerText)
                    .lineLimit(2)
            }
        }
    }
}

private struct ProxyPrecheckInlineBox: View {
    @ObservedObject var proxy: ProxyClient
    let key: String

    var body: some View {
        if !key.isEmpty {
            if proxy.prechecking.contains(key) {
                HStack(spacing: 6) {
                    ProgressView().controlSize(.small)
                    Text("Проверяем Claude, ChatGPT и Antigravity…")
                        .font(VectraTheme.ui(10.5, weight: .medium))
                        .foregroundStyle(VectraTheme.cyanLight)
                }
                .padding(.horizontal, 8)
                .padding(.vertical, 6)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(VectraTheme.cyan.opacity(0.08), in: RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous))
            } else if let result = proxy.prechecks[key] {
                ProxyPrecheckPillsView(result: result)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 6)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(VectraTheme.rowFill, in: RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous).strokeBorder(VectraTheme.borderMuted, lineWidth: 1))
            }
        }
    }
}

private final class ProxyFieldsState: ObservableObject {
    @Published var input: ProxyInput
    @Published var showsPassword = false
    @Published var error = ""
    @Published var draftCheckKey = ""
    init(_ endpoint: ProxyEndpoint?) { input = ProxyInput(endpoint) }
}

struct ProxyFields: View {
    @StateObject private var form: ProxyFieldsState
    let actionTitle: String
    let busy: Bool
    let proxy: ProxyClient?
    let apply: (String, String) -> Void

    init(endpoint: ProxyEndpoint? = nil, actionTitle: String, busy: Bool, proxy: ProxyClient? = nil, apply: @escaping (String, String) -> Void) {
        _form = StateObject(wrappedValue: ProxyFieldsState(endpoint))
        self.actionTitle = actionTitle
        self.busy = busy
        self.proxy = proxy
        self.apply = apply
    }

    private func paste(_ line: String) {
        do {
            try form.input.importLine(line)
            form.showsPassword = false
            form.error = ""
            form.draftCheckKey = ""
        } catch {
            form.error = error.localizedDescription
        }
    }

    private func runDraftPrecheck() {
        guard let proxy else { return }
        do {
            let line = try form.input.connectionLine()
            let ep = try ProxyEndpoint(line, scheme: form.input.scheme)
            let key = "draft:\(ep.endpointKey)"
            form.error = ""
            form.draftCheckKey = key
            proxy.precheck(line: line, scheme: form.input.scheme, key: key)
        } catch {
            form.error = error.localizedDescription
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            VectraSegmentedControl(
                options: [("HTTP", "http"), ("HTTPS", "https"), ("SOCKS5", "socks5")],
                selection: Binding(get: { form.input.scheme }, set: { value in
                    if form.input.scheme != value {
                        form.input.scheme = value
                        form.error = ""
                        form.draftCheckKey = ""
                    }
                })
            )
            Grid(alignment: .leading, horizontalSpacing: 8, verticalSpacing: 8) {
                GridRow {
                    Text("Адрес и порт")
                        .font(VectraTheme.ui(11.5, weight: .medium))
                        .foregroundStyle(VectraTheme.textMuted)
                    TextField("адрес:порт", text: Binding(get: { form.input.address }, set: { value in
                        // A pasted provider string may contain credentials. Split it before displaying the address.
                        if value.contains("@") || value.contains("://") || (!value.hasPrefix("[") && value.filter({ $0 == ":" }).count >= 3) {
                            paste(value)
                        } else { form.input.address = value; form.error = ""; form.draftCheckKey = "" }
                    }))
                    .vectraField()
                    .accessibilityLabel("Адрес и порт")
                }
                GridRow {
                    Text("Логин")
                        .font(VectraTheme.ui(11.5, weight: .medium))
                        .foregroundStyle(VectraTheme.textMuted)
                    TextField("Необязательно", text: Binding(get: { form.input.username }, set: { value in
                        form.input.username = value; form.error = ""; form.draftCheckKey = ""
                    }))
                        .vectraField()
                        .accessibilityLabel("Логин")
                }
                GridRow {
                    Text("Пароль")
                        .font(VectraTheme.ui(11.5, weight: .medium))
                        .foregroundStyle(VectraTheme.textMuted)
                    HStack(spacing: 6) {
                        let passwordBinding = Binding(get: { form.input.password }, set: { value in
                            form.input.password = value; form.error = ""; form.draftCheckKey = ""
                        })
                        Group {
                            if form.showsPassword { TextField("Необязательно", text: passwordBinding) }
                            else { SecureField("Необязательно", text: passwordBinding) }
                        }
                        .vectraField()
                        .accessibilityLabel("Пароль")
                        Button { form.showsPassword.toggle() } label: {
                            Image(systemName: form.showsPassword ? "eye.slash" : "eye")
                                .font(.system(size: 12, weight: .semibold))
                                .foregroundStyle(VectraTheme.textMuted)
                                .frame(width: 28, height: 28)
                                .background(VectraTheme.bgDeep, in: RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous))
                                .overlay(RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous).strokeBorder(VectraTheme.border, lineWidth: 1))
                        }.buttonStyle(.plain).accessibilityLabel(form.showsPassword ? "Скрыть пароль" : "Показать пароль")
                    }
                }
            }
            if !form.error.isEmpty {
                Text(form.error)
                    .font(VectraTheme.ui(11, weight: .medium))
                    .foregroundStyle(VectraTheme.warningLight)
                    .padding(.horizontal, 10).padding(.vertical, 6)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(VectraTheme.warning.opacity(0.12), in: RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous).strokeBorder(VectraTheme.warning.opacity(0.32), lineWidth: 1))
            }
            if let proxy {
                ProxyPrecheckInlineBox(proxy: proxy, key: form.draftCheckKey)
            }
            HStack(spacing: 8) {
                Button(proxy == nil ? "Вставить строку" : "Вставить") {
                    paste(NSPasteboard.general.string(forType: .string) ?? "")
                }
                .buttonStyle(VectraNeutralButtonStyle(compact: true))
                if proxy != nil {
                    Button("Проверить") { runDraftPrecheck() }
                        .buttonStyle(VectraNeutralButtonStyle(compact: true))
                        .disabled(form.input.address.isEmpty)
                }
                Spacer(minLength: 4)
                Button(actionTitle) {
                    do { let line = try form.input.connectionLine(); form.error = ""; apply(line, form.input.scheme) }
                    catch { form.error = error.localizedDescription }
                }
                .buttonStyle(VectraPrimaryButtonStyle(compact: true))
                .disabled(form.input.address.isEmpty)
            }
        }.disabled(busy)
    }
}

struct ProxyEditor: View {
    @ObservedObject var proxy: ProxyClient
    var store: StoreModel? = nil
    var openBuyProxy: (() -> Void)? = nil

    var body: some View {
        if let store {
            ProxyEditorObservedStore(proxy: proxy, store: store, openBuyProxy: openBuyProxy)
        } else {
            ProxyEditorContent(proxy: proxy, store: nil, openBuyProxy: openBuyProxy)
        }
    }
}

private struct ProxyEditorObservedStore: View {
    @ObservedObject var proxy: ProxyClient
    @ObservedObject var store: StoreModel
    var openBuyProxy: (() -> Void)? = nil

    var body: some View {
        ProxyEditorContent(proxy: proxy, store: store, openBuyProxy: openBuyProxy)
    }
}

private final class ProxySearchState: ObservableObject {
    @Published var query = ""
}

private struct ProxyEditorContent: View {
    @ObservedObject var proxy: ProxyClient
    let store: StoreModel?
    var openBuyProxy: (() -> Void)? = nil
    @StateObject private var search = ProxySearchState()

    private func serviceTint(_ service: String) -> (accent: Color, ink: Color) {
        switch service {
        case "Claude": return (VectraTheme.warning, VectraTheme.warningLight)
        case "ChatGPT": return (VectraTheme.teal, VectraTheme.tealLight)
        default: return (VectraTheme.violet, VectraTheme.violetLight)
        }
    }

    var body: some View {
        let items = proxy.availableProxies(store: store)
        let filteredItems = items.count > 4 ? items.filter { $0.matches(query: search.query) } : items
        let needsRecovery = !proxy.vaultWarning.isEmpty || (!proxy.ready && !proxy.paused && !proxy.expected.isEmpty)
        let showManualForm = proxy.replacing || items.isEmpty || (!proxy.ready && !proxy.paused)
        let duplicateRecoveryMessage = needsRecovery && (
            proxy.message == proxy.vaultWarning
            || proxy.message.contains("Сохранённый прокси не найден")
            || proxy.message.contains("Локальный файл прокси")
        )

        VStack(alignment: .leading, spacing: 12) {
            if needsRecovery {
                VectraCard(tone: VectraTheme.warning, padding: 12) {
                    VStack(alignment: .leading, spacing: 8) {
                        HStack(alignment: .top, spacing: 8) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .font(.system(size: 13.5, weight: .semibold))
                                .foregroundStyle(VectraTheme.warningLight)
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Прокси требует восстановления")
                                    .font(VectraTheme.ui(12.5, weight: .bold))
                                    .foregroundStyle(VectraTheme.textStrong)
                                Text(proxy.vaultWarning.isEmpty
                                     ? (proxy.message.isEmpty ? "Не удалось восстановить сохранённый прокси (\(proxy.expected))." : proxy.message)
                                     : proxy.vaultWarning)
                                    .font(VectraTheme.ui(11, weight: .regular))
                                    .foregroundStyle(VectraTheme.text)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                        HStack(spacing: 6) {
                            if !proxy.expected.isEmpty {
                                Button("Повторить") { proxy.restore() }
                                    .buttonStyle(VectraTonalButtonStyle(compact: true))
                                    .disabled(proxy.busy)
                            }
                            if let store {
                                if store.auth == nil {
                                    Button(store.authBusy ? "Ждём вход…" : "Vectra ID") {
                                        store.startVectraLogin()
                                    }
                                    .buttonStyle(VectraTonalButtonStyle(compact: true))
                                    .disabled(store.authBusy)
                                } else {
                                    Button(store.syncing ? "Обновляем…" : "Восстановить") {
                                        store.syncVectraPurchases(silent: false)
                                    }
                                    .buttonStyle(VectraTonalButtonStyle(compact: true))
                                    .disabled(store.syncing)
                                }
                            }
                            Spacer(minLength: 2)
                            Button("Сбросить") { proxy.resetBrokenVault() }
                                .buttonStyle(VectraDangerButtonStyle(compact: true))
                                .disabled(proxy.busy)
                        }
                    }
                }
            }

            if !items.isEmpty {
                VectraCard(padding: 12) {
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            VectraSectionLabel("Ваши прокси (\(items.count))")
                            Spacer()
                            Button(proxy.measuring ? "Проверяем…" : "Проверить все") { proxy.checkLibrary(store: store) }
                                .buttonStyle(VectraInlineButtonStyle())
                                .disabled(proxy.measuring || proxy.busy)
                        }

                        if items.count > 4 {
                            HStack(spacing: 6) {
                                Image(systemName: "magnifyingglass")
                                    .font(.system(size: 11, weight: .medium))
                                    .foregroundStyle(VectraTheme.textMuted)
                                TextField("Поиск по стране или IP…", text: $search.query)
                                    .textFieldStyle(.plain)
                                    .font(VectraTheme.ui(12, weight: .regular))
                                    .foregroundStyle(VectraTheme.textStrong)
                                if !search.query.isEmpty {
                                    Button {
                                        search.query = ""
                                    } label: {
                                        Image(systemName: "xmark.circle.fill")
                                            .font(.system(size: 11.5))
                                            .foregroundStyle(VectraTheme.textMuted)
                                    }
                                    .buttonStyle(.plain)
                                    .accessibilityLabel("Очистить поиск")
                                }
                            }
                            .padding(.horizontal, 9)
                            .frame(height: 30)
                            .background(VectraTheme.bgDeep, in: RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous))
                            .overlay(RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous).strokeBorder(VectraTheme.border, lineWidth: 1))
                        }

                        if filteredItems.isEmpty {
                            Text("Ничего не найдено")
                                .font(VectraTheme.ui(11.5, weight: .regular))
                                .foregroundStyle(VectraTheme.textMuted)
                                .frame(maxWidth: .infinity, alignment: .center)
                                .padding(.vertical, 14)
                        } else {
                            let listContent = VStack(spacing: 0) {
                                ForEach(Array(filteredItems.enumerated()), id: \.element.id) { idx, item in
                                    let isActiveCommon = proxy.isActiveAsCommon(item.endpoint)
                                    let isCurrentPaused = proxy.ready && proxy.plan?.CommonPaused == true && proxy.plan?.Common.endpointKey == item.id
                                    let assignedSvcs = proxy.assignedServices(for: item.endpoint)
                                    let isPrechecking = proxy.prechecking.contains(item.id)
                                    let precheck = proxy.prechecks[item.id]

                                    if idx > 0 {
                                        VectraDivider()
                                            .padding(.horizontal, 10)
                                    }

                                    VStack(alignment: .leading, spacing: 5) {
                                        HStack(spacing: 8) {
                                            Button {
                                                if isActiveCommon || proxy.busy { return }
                                                if isCurrentPaused {
                                                    proxy.setCommonPaused(false)
                                                } else if let saved = item.savedEntry {
                                                    proxy.selectSaved(saved)
                                                } else {
                                                    proxy.useAsCommon(line: item.connectionLine, scheme: item.endpoint.Scheme, country: item.country)
                                                }
                                            } label: {
                                                HStack(spacing: 10) {
                                                    Image(systemName: isActiveCommon ? "checkmark.circle.fill" : "circle")
                                                        .font(.system(size: 15, weight: .medium))
                                                        .foregroundStyle(isActiveCommon ? VectraTheme.tealLight : VectraTheme.textMuted.opacity(0.6))
                                                    VStack(alignment: .leading, spacing: 2) {
                                                        HStack(spacing: 6) {
                                                            Text(item.primaryLabel)
                                                                .font(VectraTheme.ui(12.5, weight: .semibold))
                                                                .foregroundStyle(VectraTheme.textStrong)
                                                                .lineLimit(1)
                                                                .layoutPriority(1)
                                                            if !item.secondaryAddress.isEmpty {
                                                                Text(item.secondaryAddress)
                                                                    .font(VectraTheme.mono(10.5, weight: .regular))
                                                                    .foregroundStyle(VectraTheme.textMuted)
                                                                    .lineLimit(1)
                                                                    .truncationMode(.middle)
                                                            }
                                                        }
                                                        if isPrechecking {
                                                            Text("Проверяем сервисы…")
                                                                .font(VectraTheme.ui(10.5, weight: .medium))
                                                                .foregroundStyle(VectraTheme.cyanLight)
                                                                .lineLimit(1)
                                                        } else if let precheck {
                                                            Text(precheck.compactOverall)
                                                                .font(VectraTheme.ui(10.5, weight: .medium))
                                                                .foregroundStyle(precheck.status == "ok" ? VectraTheme.tealLight : (precheck.status == "partial" ? VectraTheme.warningLight : VectraTheme.dangerText))
                                                                .lineLimit(1)
                                                        } else if let saved = item.savedEntry, let obs = proxy.observations[saved.id] {
                                                            Text(obs.replacingOccurrences(of: "\n", with: " · "))
                                                                .font(VectraTheme.ui(10.5, weight: .regular))
                                                                .foregroundStyle(VectraTheme.textMuted)
                                                                .lineLimit(1)
                                                        } else if let exp = item.expiresAt, !exp.isEmpty {
                                                            Text("\(item.schemeBadge) · до \(exp)")
                                                                .font(VectraTheme.ui(10.5, weight: .regular))
                                                                .foregroundStyle(VectraTheme.textMuted)
                                                                .lineLimit(1)
                                                        } else {
                                                            Text("\(item.schemeBadge) · не проверен")
                                                                .font(VectraTheme.ui(10.5, weight: .regular))
                                                                .foregroundStyle(VectraTheme.textMuted)
                                                                .lineLimit(1)
                                                        }
                                                    }
                                                    Spacer(minLength: 4)
                                                }
                                                .frame(maxWidth: .infinity, minHeight: 46, alignment: .leading)
                                                .contentShape(Rectangle())
                                            }
                                            .buttonStyle(.plain)
                                            .disabled(proxy.busy)
                                            .accessibilityAddTraits(isActiveCommon ? .isSelected : [])

                                            Button {
                                                proxy.precheck(line: item.connectionLine, scheme: item.endpoint.Scheme, key: item.id)
                                            } label: {
                                                if isPrechecking {
                                                    ProgressView().controlSize(.mini).frame(minWidth: 34)
                                                } else {
                                                    Text("Тест")
                                                }
                                            }
                                            .buttonStyle(VectraInlineButtonStyle())
                                            .disabled(isPrechecking || proxy.busy)
                                            .accessibilityLabel("Проверить прокси \(item.primaryLabel)")

                                            Menu {
                                                Button(proxy.copiedKey == item.id ? "Скопировано" : "Скопировать строку") {
                                                    proxy.copyLine(item.connectionLine)
                                                    proxy.copiedKey = item.id
                                                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                                                        if proxy.copiedKey == item.id { proxy.copiedKey = nil }
                                                    }
                                                }
                                                if let saved = item.savedEntry, !isActiveCommon {
                                                    Divider()
                                                    Button("Удалить прокси", role: .destructive) {
                                                        proxy.deleteSaved(saved)
                                                    }
                                                }
                                            } label: {
                                                Image(systemName: "ellipsis")
                                                    .font(.system(size: 11, weight: .semibold))
                                                    .foregroundStyle(VectraTheme.textMuted)
                                                    .frame(width: 26, height: 26)
                                                    .background(Color.white.opacity(0.06), in: RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous))
                                            }
                                            .menuStyle(.borderlessButton)
                                            .menuIndicator(.hidden)
                                            .fixedSize()
                                            .disabled(proxy.busy)
                                            .accessibilityLabel("Действия для прокси")
                                        }

                                        if !assignedSvcs.isEmpty {
                                            HStack(spacing: 4) {
                                                ForEach(assignedSvcs, id: \.self) { svc in
                                                    let colors = serviceTint(svc)
                                                    Text(svc)
                                                        .font(VectraTheme.ui(9.5, weight: .semibold))
                                                        .foregroundStyle(colors.ink)
                                                        .padding(.horizontal, 6)
                                                        .padding(.vertical, 1.5)
                                                        .background(colors.accent.opacity(0.14), in: RoundedRectangle(cornerRadius: VectraTheme.radiusXs, style: .continuous))
                                                }
                                            }
                                            .padding(.leading, 25)
                                        }
                                    }
                                    .padding(.horizontal, 10)
                                    .padding(.vertical, 2)
                                    .background(isActiveCommon ? VectraTheme.teal.opacity(0.08) : Color.clear)
                                }
                            }

                            Group {
                                if filteredItems.count > 4 {
                                    ScrollView {
                                        listContent
                                    }
                                    .scrollIndicators(.visible)
                                    .frame(maxHeight: 252)
                                } else {
                                    listContent
                                }
                            }
                            .background(VectraTheme.rowFill, in: RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous))
                            .clipShape(RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous))
                            .overlay(RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous).strokeBorder(VectraTheme.borderMuted, lineWidth: 1))
                        }

                        if !proxy.replacing && (proxy.ready || proxy.paused) {
                            Button("Добавить другой прокси") { proxy.replacing = true }
                                .buttonStyle(VectraNeutralButtonStyle(compact: true, fullWidth: true))
                        }
                    }
                }
            }

            if proxy.paused && !proxy.replacing && items.isEmpty {
                VectraCard(padding: 12) {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack {
                            Text("Сохранённый выход")
                                .font(VectraTheme.ui(12, weight: .regular))
                                .foregroundStyle(VectraTheme.textMuted)
                            Spacer()
                            Text(proxy.savedIP)
                                .font(VectraTheme.mono(12, weight: .semibold))
                                .foregroundStyle(VectraTheme.textStrong)
                        }
                        HStack(spacing: 8) {
                            Button("Подключить снова", action: proxy.resumeSaved)
                                .buttonStyle(VectraPrimaryButtonStyle(compact: true, fullWidth: true))
                            Button("Другой прокси") { proxy.replacing = true }
                                .buttonStyle(VectraNeutralButtonStyle(compact: true, fullWidth: true))
                        }.disabled(proxy.busy)
                    }
                }
            }

            if proxy.ready {
                VectraCard(padding: 12) {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack {
                            Text("Активный выход")
                                .font(VectraTheme.ui(12, weight: .regular))
                                .foregroundStyle(VectraTheme.textMuted)
                            Spacer()
                            Text(proxy.activeCommonTitle.isEmpty ? proxy.expected : proxy.activeCommonTitle)
                                .font(VectraTheme.mono(12, weight: .semibold))
                                .foregroundStyle(VectraTheme.cyanLight)
                                .textSelection(.enabled)
                        }
                        if let plan = proxy.plan, !plan.Profiles.isEmpty {
                            HStack(spacing: 8) {
                                Button(plan.CommonPaused == true ? "Подключить общий" : "Отключить общий") {
                                    proxy.setCommonPaused(plan.CommonPaused != true)
                                }
                                .buttonStyle(VectraNeutralButtonStyle(compact: true, fullWidth: true))
                                .disabled(proxy.busy)
                                Button("Отключить все") { proxy.replacing = false; proxy.disconnectAll() }
                                    .buttonStyle(VectraDangerButtonStyle(compact: true, fullWidth: true))
                                    .disabled(proxy.busy)
                            }
                        } else {
                            Button("Отключить прокси") { proxy.replacing = false; proxy.disconnect() }
                                .buttonStyle(VectraDangerButtonStyle(compact: true, fullWidth: true))
                                .disabled(proxy.busy)
                        }
                    }
                }
            }

            if showManualForm {
                VectraCard(padding: 12) {
                    VStack(alignment: .leading, spacing: 10) {
                        if proxy.replacing && (proxy.paused || proxy.ready || !items.isEmpty) {
                            HStack {
                                VectraSectionLabel("Новый прокси")
                                Spacer()
                                Button("Скрыть") { proxy.replacing = false }
                                    .buttonStyle(VectraInlineButtonStyle())
                            }
                        } else if !items.isEmpty {
                            VectraSectionLabel("Добавить свой прокси")
                        }
                        ProxyFields(actionTitle: "Подключить", busy: proxy.busy, proxy: proxy, apply: proxy.connect)
                        Text("Данные прокси хранятся локально в зашифрованном хранилище.")
                            .font(VectraTheme.ui(10.5, weight: .regular))
                            .foregroundStyle(VectraTheme.textMuted)
                    }
                }
            }

            if let openBuyProxy {
                VectraCard(padding: 8) {
                    VectraLinkRow(
                        icon: "bag.fill",
                        title: "Купить чистый прокси",
                        subtitle: "Статический IP без скачков и банов",
                        action: openBuyProxy
                    )
                }
            }

            if !proxy.routeWarning.isEmpty {
                Text(proxy.routeWarning)
                    .font(VectraTheme.ui(11.5, weight: .medium))
                    .foregroundStyle(VectraTheme.warningLight)
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(VectraTheme.warning.opacity(0.12), in: RoundedRectangle(cornerRadius: VectraTheme.radiusMd, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: VectraTheme.radiusMd, style: .continuous).strokeBorder(VectraTheme.warning.opacity(0.32), lineWidth: 1))
            }
            if proxy.busy {
                HStack(spacing: 6) {
                    ProgressView().controlSize(.small)
                    Text(proxy.message.isEmpty ? "Подключаем…" : proxy.message)
                        .font(VectraTheme.ui(11.5, weight: .medium))
                        .foregroundStyle(VectraTheme.cyanLight)
                }
            } else if !proxy.message.isEmpty && !duplicateRecoveryMessage {
                Text(proxy.message)
                    .font(VectraTheme.ui(11.5, weight: .regular))
                    .foregroundStyle(VectraTheme.textMuted)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
        .onAppear {
            proxy.refreshLibrary()
            if !proxy.library.entries.isEmpty && proxy.observations.isEmpty {
                proxy.checkLibrary()
            }
        }
    }
}
