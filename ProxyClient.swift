import AppKit
import CryptoKit
import IOKit
import Security
import SwiftUI
import SystemConfiguration

struct ProxyEndpoint: Codable,Equatable {
    var Scheme:String, Host:String, Port:Int, User:String, Password:String

    // URLComponents' userinfo setters differ across Foundation versions for ':'.
    // Encode each credential as a single URI component on every supported macOS.
    static func credential(_ text: String) -> String {
        let safe = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~")
        return text.addingPercentEncoding(withAllowedCharacters: safe) ?? ""
    }

    init(_ line:String, scheme:String) throws {
        let raw=line.trimmingCharacters(in:.whitespacesAndNewlines)
        var value=raw
        if !raw.contains("://") && !raw.contains("@") {
            let parts=raw.split(separator:":",maxSplits:3,omittingEmptySubsequences:false)
            if parts.count==4,let port=Int(parts[1]), (1...65535).contains(port), !parts[0].contains("[") {
                var c=URLComponents()
                c.scheme=scheme;c.host=String(parts[0]);c.port=port;c.percentEncodedUser=Self.credential(String(parts[2]));c.percentEncodedPassword=Self.credential(String(parts[3]))
                value=c.string ?? ""
            }
        }
        if !value.contains("://"){value=scheme+"://"+value}
        guard raw.utf8.count<=4096, let c=URLComponents(string:value),let h=c.host,!h.isEmpty,
              let p=c.port,(1...65535).contains(p),let proto=c.scheme?.lowercased(),
              ["http","https","socks5","socks5h"].contains(proto),c.path.isEmpty || c.path=="/",
              c.query==nil,c.fragment==nil else {throw ProxyIssue("Вставьте строку логин:пароль@адрес:порт или адрес:порт:логин:пароль.")}
        Scheme=proto=="socks5h" ? "socks5":proto;Host=h.trimmingCharacters(in:CharacterSet(charactersIn:"[]"));Port=p;User=c.percentEncodedUser?.removingPercentEncoding ?? "";Password=c.percentEncodedPassword?.removingPercentEncoding ?? ""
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
            guard let current=book.entries.first(where:{$0.id==book.current}) else{throw ProxyIssue("Не найден выбранный профиль.")}
            return current.plan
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
    var title:String {
        let ep=plan.Common
        let addr=ep.Host+":"+String(ep.Port)
        if let country, !country.isEmpty { return country+" · "+addr }
        return addr
    }
    var connectionLine:String {
        let ep=plan.Common
        var c=URLComponents()
        c.scheme=ep.Scheme
        c.host=ep.Host
        c.port=ep.Port
        if !ep.User.isEmpty || !ep.Password.isEmpty { c.percentEncodedUser=ProxyEndpoint.credential(ep.User) }
        if !ep.Password.isEmpty { c.percentEncodedPassword=ProxyEndpoint.credential(ep.Password) }
        return c.string ?? "\(ep.Scheme)://\(ep.Host):\(ep.Port)"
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
    private static let keychainService = "local.aiexitguard.vault.master"
    private static let keychainLock = NSLock()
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
        let dir = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/Application Support/AI Exit Guard/vault", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try? FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: dir.path)
        return dir
    }

    private static func legacyKey(for name: String) -> SymmetricKey {
        let material = Data("local.aiexitguard.vault.v1|\(hardwareID)|\(NSUserName())|\(name)".utf8)
        return SymmetricKey(data: SHA256.hash(data: material))
    }

    private static func keychainKey(for name: String, createIfMissing: Bool) -> SymmetricKey? {
        keychainLock.lock()
        defer { keychainLock.unlock() }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: name,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecSuccess, let keyData = item as? Data, keyData.count == 32 {
            return SymmetricKey(data: keyData)
        }
        guard status == errSecItemNotFound, createIfMissing else { return nil }
        let generated = SymmetricKey(size: .bits256)
        let keyData = generated.withUnsafeBytes { Data($0) }
        let addQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrAccount as String: name,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            kSecValueData as String: keyData
        ]
        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        if addStatus == errSecSuccess {
            return generated
        }
        if addStatus == errSecDuplicateItem {
            var retryItem: CFTypeRef?
            if SecItemCopyMatching(query as CFDictionary, &retryItem) == errSecSuccess,
               let existing = retryItem as? Data, existing.count == 32 {
                return SymmetricKey(data: existing)
            }
        }
        return nil
    }

    private static func fileURL(for name: String) throws -> URL {
        try folder().appendingPathComponent("\(name).vault")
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
        let key = keychainKey(for: name, createIfMissing: true) ?? legacyKey(for: name)
        let sealed = try AES.GCM.seal(data, using: key)
        guard let combined = sealed.combined else { throw ProxyIssue("Не удалось зашифровать данные.") }
        let url = try fileURL(for: name)
        try writeAtomicRestricted(combined, to: url)
    }

    static func read(name: String) throws -> Data? {
        let url = try fileURL(for: name)
        guard FileManager.default.fileExists(atPath: url.path) else { return nil }
        let combined = try Data(contentsOf: url)
        let box = try AES.GCM.SealedBox(combined: combined)
        if let kcKey = keychainKey(for: name, createIfMissing: false),
           let plaintext = try? AES.GCM.open(box, using: kcKey) {
            return plaintext
        }
        let plaintext = try AES.GCM.open(box, using: legacyKey(for: name))
        if let kcKey = keychainKey(for: name, createIfMissing: true),
           let sealed = try? AES.GCM.seal(plaintext, using: kcKey),
           let migrated = sealed.combined {
            try? writeAtomicRestricted(migrated, to: url)
        }
        return plaintext
    }

    static func clear(name: String) {
        if let url = try? fileURL(for: name) {
            try? FileManager.default.removeItem(at: url)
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
    @Published private(set) var plan:ProxyPlan?
    @Published private(set) var leases=[String:Int64]()
    @Published var profileMessage=""
    @Published var copiedId:UUID?=nil
    @Published var buyCountry="Нидерланды"
    var profileChanged:((String)->Void)?
    func expectedIP(_ service:String)->String {plan?.Profiles[service]?.Expected ?? expected}
    @Published private(set) var proxyOnly=false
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
    private func loadLibrary()throws -> ProxyLibrary {
        guard let raw=try ProxyVault.readForUpdate() else {
            guard savedIP.isEmpty else{throw ProxyIssue("Не удалось прочитать сохранённый прокси.")}
            return ProxyLibrary(entries:[],current:nil)
        }
        if let book=try? JSONDecoder().decode(ProxyLibrary.self,from:raw){
            guard book.entries.contains(where:{$0.id==book.current}) else{throw ProxyIssue("Не найден выбранный профиль.")}
            return book
        }
        var book=ProxyLibrary(entries:[],current:nil)
        book.select(try ProxyPlan.load(raw),ip:savedIP,id:nil)
        try ProxyVault.save(JSONEncoder().encode(book))
        return book
    }
    func refreshLibrary(){
        do { library=try loadLibrary() }catch{message=error.localizedDescription}
    }
    private func saveLibrary(_ book:ProxyLibrary)throws {
        try ProxyVault.save(JSONEncoder().encode(book))
        library=book
    }
    private func persist(_ profile:ProxyPlan,ip:String,id:UUID?)throws {
        var book=try loadLibrary()
        book.select(profile,ip:ip,id:id)
        try saveLibrary(book)
    }
    private func measure(_ ep:ProxyEndpoint,service:String,pin:String)throws -> ProxyMeasurement {
        struct Request:Encodable {let Endpoint:ProxyEndpoint,Service:String,Expected:String}
        let res = try runCommand("proxy-profile-check", JSONEncoder().encode(Request(Endpoint:ep,Service:service,Expected:pin)))
        guard !res.timedOut, res.status==0 else {
            throw ProxyIssue(res.timedOut ? "Превышено время проверки прокси." : "Прокси не ответил на проверку.")
        }
        return try JSONDecoder().decode(ProxyMeasurement.self,from:res.data)
    }
    func checkLibrary(){
        guard !measuring,!library.entries.isEmpty else{return}
        let entries=library.entries
        measuring=true
        DispatchQueue.global(qos:.utility).async {
            for entry in entries {
                var lines=[String]()
                if entry.plan.Profiles.isEmpty {
                    lines.append((try? self.measure(entry.plan.Common,service:"",pin:entry.ip))?.title ?? "Нет ответа")
                }else{
                    for service in Self.services {
                        let route=entry.plan.Profiles[service]
                        if route==nil && entry.plan.CommonPaused==true {lines.append(service+" · общий на паузе");continue}
                        let value=(try? self.measure(route?.Endpoint ?? entry.plan.Common,service:service,pin:route?.Expected ?? entry.ip))?.title ?? "Нет ответа"
                        lines.append(service+" · "+value)
                    }
                }
                let answer=lines.joined(separator:"\n")+" · "+Date().formatted(date:.omitted,time:.shortened)
                DispatchQueue.main.async {self.observations[entry.id]=answer}
            }
            DispatchQueue.main.async {self.measuring=false}
        }
    }
    func selectSaved(_ entry:SavedProxy){
        do {try activate(entry.plan,pin:entry.ip.isEmpty ? nil : entry.ip,id:entry.id)}catch{message=error.localizedDescription}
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

    private func acknowledgment(_ line:String,accept:Set<String>)->String? {
        guard let lifetime,let response,let server,server.isRunning else{return nil}
        do {
            try lifetime.fileHandleForWriting.write(contentsOf:Data((line+"\n").utf8))
            var fd=pollfd(fd:response.fileDescriptor,events:Int16(POLLIN),revents:0)
            guard poll(&fd,1,1500)>0,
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
        next.Profiles.removeValue(forKey:service);apply(next,service:service)
    }
    func useIndividual(_ service:String,line:String,scheme:String){
        guard !busy,let current=plan,Self.services.contains(service) else{return}
        do{
            let ep=try ProxyEndpoint(line,scheme:scheme)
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
        var readyFD=pollfd(fd:output.fileHandleForReading.fileDescriptor,events:Int16(POLLIN),revents:0)
        guard poll(&readyFD,1,3000)>0,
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
        guard !expected.isEmpty else{return}
        do {guard let stored=ProxyVault.read() else{throw ProxyIssue("Сохранённый прокси не найден. Переподключите его в настройках.")}
            let data=try JSONEncoder().encode(ProxyPlan.load(stored))
            do {try relay(data)} catch {retryRelay(data);return}
            finishRestore()
        }
        catch {message=error.localizedDescription}
    }
    private func syncFilter(connected:Bool)throws {
        let home=FileManager.default.homeDirectoryForCurrentUser
        let managed=home.appendingPathComponent("Library/LaunchAgents/local.aiexitguard.filter.plist")
        let paused=home.appendingPathComponent("Library/Application Support/AI Exit Guard/paused-filter.plist")
        guard FileManager.default.fileExists(atPath:managed.path) || FileManager.default.fileExists(atPath:paused.path) else{return}
        let build=Bundle.main.object(forInfoDictionaryKey:"CFBundleVersion") as? String ?? ""
        let update=connected && defaults.string(forKey:"filterProfileBuild") != build
        let task=Process()
        task.executableURL=Bundle.main.resourceURL!.appendingPathComponent("guard")
        task.arguments=[connected ? (update ? "filter-refresh" : "filter-resume") : "filter-pause"]
        task.standardOutput=FileHandle.nullDevice;task.standardError=FileHandle.nullDevice
        let done=DispatchSemaphore(value:0)
        task.terminationHandler={ _ in done.signal() }
        try task.run()
        if done.wait(timeout:.now()+20) == .timedOut {
            if task.isRunning {
                task.terminate()
                if done.wait(timeout:.now()+1) == .timedOut && task.isRunning {
                    Darwin.kill(task.processIdentifier,SIGKILL)
                    _ = done.wait(timeout:.now()+1)
                }
            }
            throw ProxyIssue("Превышено время переключения системного фильтра Guard.")
        }
        guard task.terminationStatus==0 else {throw ProxyIssue("Не удалось переключить системный фильтр Guard.")}
        if update {defaults.set(build,forKey:"filterProfileBuild")}
    }
    private func finishRestore() {
        ready=true;routeWarning="";message=""
        restoreSavedPAC()
        do {try syncFilter(connected:true)} catch {routeWarning=error.localizedDescription}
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
        do {try activate(ProxyPlan(Common:ProxyEndpoint(line,scheme:scheme),Profiles:[:]),pin:nil)}
        catch {message=error.localizedDescription}
    }
    func resumeSaved(){
        guard paused,!busy else{return}
        do {
            guard let data=ProxyVault.read(),!savedIP.isEmpty else {throw ProxyIssue("Не удалось открыть сохранённый прокси.")}
            try activate(ProxyPlan.load(data),pin:savedIP,id:try loadLibrary().current)
        }catch{message=error.localizedDescription}
    }
    private func activate(_ profile:ProxyPlan,pin:String?,id:UUID?=nil)throws {
        guard !busy,(ready || expected.isEmpty) else{return}
        routeWarning=""
        let switching=ready
        do {
            let saved=try JSONEncoder().encode(profile)
            busy=true;message="Проверяем выбранный прокси…"
            DispatchQueue.global(qos:.userInitiated).async {
                var measured=pin ?? ""
                do {
                    if profile.CommonPaused != true {
                        if profile.Profiles.isEmpty {
                            let res=try self.runCommand("proxy-check",JSONEncoder().encode(profile.Common))
                            let value=String(data:res.data,encoding:.utf8)?.trimmingCharacters(in:.whitespacesAndNewlines) ?? ""
                            guard !res.timedOut else { throw ProxyIssue("Превышено время проверки прокси.") }
                            guard res.status==0,!value.isEmpty else{throw ProxyIssue(value.isEmpty ? "Проверка не завершилась." : value)}
                            measured=value
                        } else {
                            for service in Self.services where profile.Profiles[service]==nil {
                                let r=try self.measure(profile.Common,service:service,pin:measured)
                                guard r.Status=="ok",!r.IP.isEmpty else{throw ProxyIssue("Не подтверждён общий выход для "+service+".")}
                                measured=r.IP
                            }
                        }
                    }
                    for (service,route) in profile.Profiles {
                        guard try self.measure(route.Endpoint,service:service,pin:route.Expected).Status=="ok" else{throw ProxyIssue("Не подтверждён отдельный выход для "+service+".")}
                    }
                    guard !measured.isEmpty else{throw ProxyIssue("Профиль не содержит закреплённого выхода.")}
                }catch{
                    let reason=error.localizedDescription
                    DispatchQueue.main.async{self.busy=false;self.message=reason}
                    return
                }
                let result=measured
                DispatchQueue.main.async {
                    do {
                        if let pin, !pin.isEmpty, pin != result {
                            self.busy=false;self.message="Выходной IP изменился. Для подключения нового адреса настройте прокси заново.";return
                        }
                        if switching {
                            guard self.ready else{throw ProxyIssue("Текущий прокси восстанавливается. Повторите переключение.")}
                            try self.switchRunning(profile,data:saved,ip:result,id:id)
                            self.busy=false;self.replacing=false;self.message="Прокси переключён."
                            self.profileChanged?("Common");return
                        }
                        if self.defaults.object(forKey:"proxyOnly") == nil {self.defaults.set(true,forKey:"proxyOnly")}
                        try self.persist(profile,ip:result,id:id)
                        self.defaults.set(result,forKey:"proxyExpected")
                        self.paused=true;self.defaults.set(true,forKey:"proxyPaused")
                        try self.relay(saved)
                        try SystemRoute.change(enable:true)
                        self.expected=result
                        let alreadyOn=DirectRouteLock.read() == .on
                        self.domainRoutes.apply(true) { ok in
                            self.busy=false
                            guard ok else {
                                let reason=self.domainRoutes.message
                                self.finishDisconnect()
                                self.routeWarning=reason
                                return
                            }
                            if !alreadyOn {self.defaults.set(true,forKey:"manageModelDomains")}
                            self.replacing=false;self.paused=false;self.defaults.removeObject(forKey:"proxyPaused");self.routeWarning=""
                            do {try self.syncFilter(connected:true)} catch {self.routeWarning=error.localizedDescription}
                            self.ready=self.server?.isRunning == true
                            self.message=self.ready ? "Прокси подключён." : "Восстанавливаем подключение…"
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
                    }
                }
            }
        } catch {message=error.localizedDescription}
    }
    private func switchRunning(_ next:ProxyPlan,data:Data,ip:String,id:UUID?)throws {
        guard let previous=assessmentSpec,let old=plan else{throw ProxyIssue("Текущий прокси восстанавливается.")}
        var book=try loadLibrary()
        book.select(next,ip:ip,id:id)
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
    private func finishDisconnect() {
        do {try syncFilter(connected:false);try SystemRoute.change(enable:false);defaults.removeObject(forKey:"manageModelDomains");stop();plan=nil;routeWarning="";paused = !savedIP.isEmpty;defaults.set(paused,forKey:"proxyPaused");defaults.removeObject(forKey:"restoreGuardPAC");expected="";message="Прокси отключён.";routeChanged?()}
        catch {message=error.localizedDescription}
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
            } else {
                try ProxyVault.save(try JSONEncoder().encode(book))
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
            }
        } catch { message = error.localizedDescription }
    }
    func copySaved(_ entry:SavedProxy) {
        let pb = NSPasteboard.general
        pb.clearContents()
        let item = NSPasteboardItem()
        item.setString(entry.connectionLine, forType: .string)
        item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.TransientType"))
        pb.writeObjects([item])
    }
    func addPurchasedProxy(country:String, line:String, scheme:String="socks5", bindService:String?=nil) {
        guard !busy else { return }
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        let lower = trimmed.lowercased()
        let detectedScheme: String
        if lower.hasPrefix("https://") {
            detectedScheme = "https"
        } else if lower.hasPrefix("http://") {
            detectedScheme = "http"
        } else if lower.hasPrefix("socks5://") || lower.hasPrefix("socks5h://") {
            detectedScheme = "socks5"
        } else {
            detectedScheme = scheme
        }
        if let svc = bindService, !svc.isEmpty, Self.services.contains(svc), ready, plan != nil {
            useIndividual(svc, line: trimmed, scheme: detectedScheme)
            return
        }
        do {
            let ep = try ProxyEndpoint(trimmed, scheme: detectedScheme)
            var book = try loadLibrary()
            let next = ProxyPlan(Common: ep, Profiles: [:])
            book.select(next, ip: "", id: nil, country: country)
            try ProxyVault.save(try JSONEncoder().encode(book))
            library = book
            if !ready {
                paused = false
                defaults.removeObject(forKey: "proxyPaused")
            }
            if let entry = book.entries.last { selectSaved(entry) }
        } catch { message = error.localizedDescription }
    }
    func shutdown(){stop()}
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
        if !username.isEmpty || !password.isEmpty { url.percentEncodedUser = ProxyEndpoint.credential(username) }
        if !password.isEmpty { url.percentEncodedPassword = ProxyEndpoint.credential(password) }
        guard let line = url.string else { throw ProxyIssue("Проверьте адрес прокси.") }
        _ = try ProxyEndpoint(line, scheme: scheme)
        return line
    }
}

private final class ProxyFieldsState: ObservableObject {
    @Published var input: ProxyInput
    @Published var showsPassword = false
    @Published var error = ""
    init(_ endpoint: ProxyEndpoint?) { input = ProxyInput(endpoint) }
}

struct ProxyFields: View {
    @StateObject private var form: ProxyFieldsState
    let actionTitle: String
    let busy: Bool
    let apply: (String, String) -> Void

    init(endpoint: ProxyEndpoint? = nil, actionTitle: String, busy: Bool, apply: @escaping (String, String) -> Void) {
        _form = StateObject(wrappedValue: ProxyFieldsState(endpoint))
        self.actionTitle = actionTitle
        self.busy = busy
        self.apply = apply
    }

    private func paste(_ line: String) {
        do {
            try form.input.importLine(line)
            form.showsPassword = false
            form.error = ""
        } catch {
            form.error = error.localizedDescription
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            VectraSegmentedControl(
                options: [("HTTP", "http"), ("HTTPS", "https"), ("SOCKS5", "socks5")],
                selection: $form.input.scheme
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
                        } else { form.input.address = value; form.error = "" }
                    }))
                    .vectraField()
                    .accessibilityLabel("Адрес и порт")
                }
                GridRow {
                    Text("Логин")
                        .font(VectraTheme.ui(11.5, weight: .medium))
                        .foregroundStyle(VectraTheme.textMuted)
                    TextField("Необязательно", text: $form.input.username)
                        .vectraField()
                        .accessibilityLabel("Логин")
                }
                GridRow {
                    Text("Пароль")
                        .font(VectraTheme.ui(11.5, weight: .medium))
                        .foregroundStyle(VectraTheme.textMuted)
                    HStack(spacing: 6) {
                        Group {
                            if form.showsPassword { TextField("Необязательно", text: $form.input.password) }
                            else { SecureField("Необязательно", text: $form.input.password) }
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
            HStack {
                Button("Вставить строку") { paste(NSPasteboard.general.string(forType: .string) ?? "") }
                    .buttonStyle(VectraNeutralButtonStyle(compact: true))
                Spacer()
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
    @ObservedObject var proxy:ProxyClient
    var openBuyProxy:(()->Void)? = nil
    var body:some View {
        VStack(alignment:.leading,spacing:12) {
            if !proxy.library.entries.isEmpty {
                VectraCard(padding: 12) {
                    VectraSectionLabel("Сохранённые прокси")
                        .padding(.bottom, 8)
                    ScrollView {
                        VStack(alignment:.leading,spacing:6){
                            ForEach(proxy.library.entries) { entry in
                                HStack(spacing:8) {
                                    VStack(alignment:.leading, spacing: 2) {
                                        Text(entry.title)
                                            .font(VectraTheme.ui(12.5, weight: .semibold))
                                            .foregroundStyle(VectraTheme.textStrong)
                                        Text(proxy.observations[entry.id] ?? (proxy.measuring ? "Проверяем выход…" : "Выход ещё не проверен"))
                                            .font(VectraTheme.ui(11, weight: .regular))
                                            .foregroundStyle(VectraTheme.textMuted)
                                    }
                                    Spacer(minLength: 4)
                                    Button {
                                        proxy.copySaved(entry)
                                        proxy.copiedId = entry.id
                                        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                                            if proxy.copiedId == entry.id { proxy.copiedId = nil }
                                        }
                                    } label: {
                                        Image(systemName: proxy.copiedId == entry.id ? "checkmark" : "doc.on.doc")
                                            .font(.system(size: 11.5, weight: .semibold))
                                            .foregroundStyle(proxy.copiedId == entry.id ? VectraTheme.tealLight : VectraTheme.cyanLight)
                                            .frame(width: 26, height: 26)
                                            .background(VectraTheme.cyan.opacity(0.10), in: RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous))
                                    }.buttonStyle(.plain).help("Скопировать строку прокси")
                                    if proxy.ready && proxy.library.current==entry.id {
                                        let isPaused = proxy.plan?.CommonPaused == true
                                        VectraBadge(
                                            text: isPaused ? "На паузе" : "Подключён",
                                            accent: isPaused ? VectraTheme.textMuted : VectraTheme.teal,
                                            textColor: isPaused ? VectraTheme.textMuted : VectraTheme.tealLight,
                                            muted: isPaused
                                        )
                                    } else {
                                        Button("Подключить"){proxy.selectSaved(entry)}
                                            .buttonStyle(VectraTonalButtonStyle(compact: true))
                                            .disabled(proxy.busy)
                                        Button { proxy.deleteSaved(entry) } label: {
                                            Image(systemName: "trash")
                                                .font(.system(size: 11, weight: .semibold))
                                                .foregroundStyle(VectraTheme.dangerText)
                                                .frame(width: 26, height: 26)
                                                .background(VectraTheme.danger.opacity(0.10), in: RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous))
                                        }.buttonStyle(.plain).disabled(proxy.busy).help("Удалить прокси")
                                    }
                                }
                                .padding(.horizontal, 9)
                                .padding(.vertical, 7)
                                .background(VectraTheme.rowFill, in: RoundedRectangle(cornerRadius: VectraTheme.radiusSm, style: .continuous))
                            }
                        }
                    }.frame(maxHeight:160)
                    VectraDivider(verticalPadding: 8)
                    HStack {
                        Button(proxy.measuring ? "Проверяем…" : "Проверить выходы"){proxy.checkLibrary()}
                            .buttonStyle(VectraNeutralButtonStyle(compact: true))
                            .disabled(proxy.measuring)
                        Spacer()
                        if !proxy.replacing {
                            Button("Добавить прокси"){proxy.replacing=true}
                                .buttonStyle(VectraPrimaryButtonStyle(compact: true))
                        }
                    }
                }
            }
            if proxy.paused && !proxy.replacing && proxy.library.entries.isEmpty {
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
                            Button("Подключить снова",action:proxy.resumeSaved)
                                .buttonStyle(VectraPrimaryButtonStyle(compact: true))
                            Button("Другой прокси"){proxy.replacing=true}
                                .buttonStyle(VectraNeutralButtonStyle(compact: true))
                        }.disabled(proxy.busy)
                    }
                }
            } else if proxy.replacing || (proxy.expected.isEmpty && proxy.library.entries.isEmpty) {
                VectraCard(padding: 12) {
                    VStack(alignment: .leading, spacing: 10) {
                        if proxy.replacing && (proxy.paused || proxy.ready || !proxy.library.entries.isEmpty) {
                            HStack {
                                VectraSectionLabel("Новый прокси")
                                Spacer()
                                Button("Отменить добавление"){proxy.replacing=false}
                                    .buttonStyle(VectraNeutralButtonStyle(compact: true))
                            }
                        }
                        ProxyFields(actionTitle: "Подключить", busy: proxy.busy, apply: proxy.connect)
                        Text("Данные прокси хранятся локально в зашифрованном хранилище.")
                            .font(VectraTheme.ui(10.5, weight: .regular))
                            .foregroundStyle(VectraTheme.textMuted)
                    }
                }
            } else if proxy.ready {
                VectraCard(padding: 12) {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack {
                            Text("Выбранный выход")
                                .font(VectraTheme.ui(12, weight: .regular))
                                .foregroundStyle(VectraTheme.textMuted)
                            Spacer()
                            Text(proxy.expected)
                                .font(VectraTheme.mono(12, weight: .semibold))
                                .foregroundStyle(VectraTheme.cyanLight)
                                .textSelection(.enabled)
                        }
                        if let plan=proxy.plan,!plan.Profiles.isEmpty {
                            HStack(spacing: 8) {
                                Button(plan.CommonPaused==true ? "Подключить общий":"Отключить общий"){proxy.setCommonPaused(plan.CommonPaused != true)}
                                    .buttonStyle(VectraTonalButtonStyle(compact: true))
                                    .disabled(proxy.busy)
                                Spacer()
                                Button("Отключить все прокси"){proxy.replacing=false;proxy.disconnectAll()}
                                    .buttonStyle(VectraDangerButtonStyle(compact: true))
                                    .disabled(proxy.busy)
                            }
                        } else {
                            Button("Отключить прокси"){proxy.replacing=false;proxy.disconnect()}
                                .buttonStyle(VectraDangerButtonStyle(compact: true, fullWidth: true))
                                .disabled(proxy.busy)
                        }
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
            if proxy.busy { ProgressView().controlSize(.small) }
            if !proxy.message.isEmpty {
                Text(proxy.message)
                    .font(VectraTheme.ui(11.5, weight: .regular))
                    .foregroundStyle(VectraTheme.textMuted)
                    .fixedSize(horizontal:false,vertical:true)
            }
        }.onAppear{proxy.refreshLibrary();proxy.checkLibrary()}
    }
}
