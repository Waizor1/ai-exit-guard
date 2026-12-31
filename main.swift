import AppKit
import CoreText
import Darwin
import SwiftUI
import Combine
import Network
import CFNetwork
import UserNotifications
import ServiceManagement

func runBoundedProcess(
    executableURL: URL,
    arguments: [String],
    environment: [String: String]? = nil,
    stdin: Data? = nil,
    timeout: TimeInterval = 30
) -> (stdout: Data, status: Int32, timedOut: Bool)? {
    let p = Process()
    p.executableURL = executableURL
    p.arguments = arguments
    if let environment { p.environment = environment }
    let out = Pipe()
    p.standardOutput = out
    p.standardError = FileHandle.nullDevice
    var inPipe: Pipe? = nil
    if stdin != nil {
        let pipe = Pipe()
        p.standardInput = pipe
        inPipe = pipe
    }
    let done = DispatchSemaphore(value: 0)
    p.terminationHandler = { _ in done.signal() }
    do {
        try p.run()
    } catch {
        return nil
    }
    let readGroup = DispatchGroup()
    let dataLock = NSLock()
    var collected = Data()
    readGroup.enter()
    DispatchQueue.global(qos: .utility).async {
        let chunk = out.fileHandleForReading.readDataToEndOfFile()
        try? out.fileHandleForReading.close()
        dataLock.lock()
        collected = chunk
        dataLock.unlock()
        readGroup.leave()
    }
    if let stdin, let inPipe {
        do {
            try inPipe.fileHandleForWriting.write(contentsOf: stdin)
        } catch {}
        try? inPipe.fileHandleForWriting.close()
    }
    var timedOut = false
    if done.wait(timeout: .now() + timeout) == .timedOut {
        timedOut = true
        if p.isRunning {
            p.terminate()
            if done.wait(timeout: .now() + 1) == .timedOut && p.isRunning {
                Darwin.kill(p.processIdentifier, SIGKILL)
                _ = done.wait(timeout: .now() + 1)
            }
        }
    }
    _ = readGroup.wait(timeout: .now() + 2)
    dataLock.lock()
    let finalData = collected
    dataLock.unlock()
    return (finalData, timedOut ? -1 : p.terminationStatus, timedOut)
}

struct Reading: Decodable, Equatable {
    let Host, IP, AssessmentIP, Status, Detail, RiskDetail, Checked: String
    let Trust, Risk: Double?
    let Country, Network, InfoDetail: String
    let Signals: [String]?
    let TraceCountry: String?
    let InfoChecked, InfoUnavailable: Bool?
    var infoFinished:Bool {InfoChecked == true || InfoUnavailable == true}
    var ipRisk: Double? {
        guard !IP.isEmpty, let risk=Risk, (0...100).contains(risk) else {return nil}
        return risk
    }
    func finding(now:Date) -> Finding {
        if Host=="accounts.google.com", RegionPolicy.issue(host:Host,country:TraceCountry,now:now) == .unsupportedCountry {return .unsupportedCountry}
        guard !IP.isEmpty else {return .domainUnavailable}
        let region = RegionPolicy.issue(host:Host, country:TraceCountry, now:now)
        if region == .unsupportedCountry {return .unsupportedCountry}
        if Status == "measuring" {return .waiting}
        let trust = IP == AssessmentIP ? Trust.flatMap { (0...100).contains($0) ? $0 : nil } : nil
        if let trust, trust <= 100.0/3 {return .riskyAI}
        if let risk=ipRisk, risk>66 {return .riskyIP}
        if let trust, trust <= 200.0/3 {return .moderateAI}
        if let risk=ipRisk, risk>33 {return .moderateIP}
        if let region {return region}
        guard ipRisk != nil else {return .riskUnavailable}
        if RegionPolicy.isKnown(Country), Country != TraceCountry {return .regionConflict}
        if !infoFinished {return InfoDetail.isEmpty ? .waiting : .infoUnavailable}
        if Host=="accounts.google.com" && Status=="google" {return IP == AssessmentIP ? .clear : .trustUnavailable}
        if trust != nil {return .clear}
        if Status == "split", !AssessmentIP.isEmpty, AssessmentIP != IP {return .reputationOnly}
        return .trustUnavailable
    }
}

enum ProxyHealth: Equatable {
    case ok, reputationOnly, degraded, unreachable, authError
}

struct DiagnosticChainStep: Identifiable, Equatable {
    enum State: Equatable { case ok, warn, bad, pending, neutral }
    let id: String
    let title: String
    let detail: String
    let state: State
}

final class Monitor: NSObject, ObservableObject {
    @Published var repairedMCPHosts: [String] = []
    var suspendMCPDNS: () -> Void = {}
    @Published var systemDNSEnabled: Bool = {
        UserDefaults.standard.object(forKey: "systemDNS") as? Bool ?? true
    }()
    @Published var systemDNSState: SystemDNSState = .off
    var setSystemDNSEnabled: (Bool) -> Void = { _ in }
    @Published var rows = [String:Reading]()
    @Published var running = false
    @Published var note = ""
    @Published var fresh = Set<String>()
    @Published var online = false
    @Published var selectedService: String?
    @Published var technical = false
    @Published var showHistory = false
    @Published private(set) var lastCheckedAt: Date?
    @Published private(set) var lastCheckHadIssue = false
    @Published private(set) var nextRetryAt: Date?
    @Published var proxyIPsCopied = false
    var checkHostViaVPN: (String) -> Bool = RuntimePAC.isHostViaVPN
    var activeVPNName: () -> String = RuntimePAC.activeVPNLabel
    let proxy=ProxyClient()
    let antigravity=AntigravityPatch()
    let updater=AppUpdater()
    let store=StoreModel()
    var killSwitch:KillSwitch { proxy.domainRoutes }
    @Published var proxySettings=false
    @Published var showConnections=false
    @Published var connectionHeight:CGFloat=300
    let connections=ConnectionList()
    var history=ExitHistory()
    @Published var permissions = false
    @Published var reportCopied = false
    @Published var diagBusy = false
    @Published var diagState = "idle"
    @Published var diagReportID = ""
    @Published var diagDetail = ""
    @Published var diagNote = ""
    @Published var diagContact = ""
    @Published var diagCodeCopied = false
    private var lastDiagJSON = ""
    @Published var panelOpenEpoch = 0
    @Published var notificationState = "Проверяем"
    @Published var loginState = "Проверяем"
    var policyDate: () -> Date = Date.init
    var changed: (() -> Void)?
    private var postPurchaseCheck: AnyCancellable?
    private var purchaseSync: AnyCancellable?

    override init() {
        super.init()
        proxy.syncPurchasedProxies(store.purchases)
        store.onPurchasesSynced = { [weak self] items, explicit in
            self?.proxy.syncPurchasedProxies(items, allowQuarantine: explicit)
        }
        purchaseSync = store.$purchases
            .dropFirst()
            .receive(on: DispatchQueue.main)
            .sink { [weak self] items in
                self?.proxy.syncPurchasedProxies(items)
            }
        store.onOrderPaid = { [weak self] item in
            guard let self else { return }
            if let line = item.proxyLine, !line.isEmpty {
                let defaultCountry = item.kind == "claude_account" ? "US" : self.store.selectedCountry
                let bindService = item.bindService ?? (item.kind == "claude_account" ? "Claude" : nil)
                self.proxy.addPurchasedProxy(
                    country: item.country ?? defaultCountry,
                    line: line,
                    bindService: bindService
                )
                if item.kind == "proxy" {
                    self.store.screen = nil
                }
                self.notify("Чистый прокси подключён — можно работать.")
                self.postPurchaseCheck?.cancel()
                self.postPurchaseCheck = self.proxy.$ready
                    .combineLatest(self.proxy.$busy)
                    .filter { ready, busy in ready && !busy }
                    .first()
                    .receive(on: DispatchQueue.main)
                    .sink { [weak self] _ in
                        self?.check()
                    }
            }
        }
        store.refreshCatalog()
        store.resumePendingOrderIfNeeded()
    }
    static let hosts = ["claude.ai", "api.anthropic.com", "chatgpt.com", "api.openai.com"]
    static let googleHost="accounts.google.com"
    static func service(_ host:String)->String {
        if host==googleHost {return "Antigravity"}
        return hosts.prefix(2).contains(host) ? "Claude":"ChatGPT"
    }
    static func serviceHosts(_ service:String)->[String] {
        if service=="Antigravity" {return [googleHost]}
        return hosts.filter{Self.service($0)==service}
    }
    var monitoredHosts:[String] {
        guard let plan=proxy.plan else{return Self.hosts}
        let hosts=Self.hosts+[Self.googleHost]
        return plan.CommonPaused == true ? hosts.filter{plan.Profiles[Self.service($0)] != nil} : hosts
    }
    static let refreshInterval: TimeInterval = 120
    static let maxAge: TimeInterval = 180
    private let iso = ISO8601DateFormatter()
    private var lastAttempt = Date.distantPast
    private var retryAt:Date?
    private var advisoryRetriesLeft = 0
    private var recoveryDelay:TimeInterval=5
    @Published private(set) var received = Set<String>()
    // This helper opens direct connections. A system proxy can give clients another exit.
    static func proxyEnabled(_ settings: [String: Any]) -> Bool {
        let keys = ["HTTPEnable", "HTTPSEnable", "SOCKSEnable", "ProxyAutoConfigEnable", "ProxyAutoDiscoveryEnable"]
        if keys.contains(where: { (settings[$0] as? NSNumber)?.boolValue == true }) { return true }
        return settings.values.contains { value in
            if let nested = value as? [String: Any] { return proxyEnabled(nested) }
            if let group = value as? [[String: Any]] { return group.contains(where: proxyEnabled) }
            return false
        }
    }
    var proxyAllowsProbe: () -> Bool = {
        guard let settings = CFNetworkCopySystemProxySettings()?.takeRetainedValue() as? [String: Any] else { return false }
        return !Monitor.proxyEnabled(settings)
    }
    @Published private(set) var directProbeAllowed = true
    private func updateProxy() {
        let allowed:Bool
        if proxy.expected.isEmpty {allowed=proxyAllowsProbe()} else {
            allowed=proxy.ready
            proxy.applyTunnelRoute()
        }
        guard allowed != directProbeAllowed else { return }
        directProbeAllowed = allowed
        invalidate("")
        lastAttempt = .distantPast
    }
    func finding(_ host:String) -> Finding {
        guard online && directProbeAllowed else {return .incomplete}
        guard fresh.contains(host), let row=rows[host] else {return running ? .waiting : .incomplete}
        if !proxy.expected.isEmpty, !row.IP.isEmpty, row.IP != proxy.expectedIP(Self.service(host)) {return .differentExit}
        let result=row.finding(now:policyDate())
        if running && !received.contains(host) && result.verdict != .avoid {return .waiting}
        let time=Date()
        if !row.IP.isEmpty, history.restricted(host,now:time) {
            if !history.known(host,ip:row.IP,now:time) && result.verdict != .avoid {return .frequentSwitch}
            return result
        }
        if (result.verdict == .clear || result == .waiting),
           history.awaitingConfirmation(host,ip:row.IP,now:time,interval:Self.refreshInterval) {
            return .changingIP
        }
        return result
    }
    func route(_ host:String) -> Recommendation {finding(host).verdict}
    private var previous = [String:(Finding,Date)]()
    // Presentation only. A diagnostic timeout cannot grant or extend a relay lease.
    private var verifiedExit = [String:(ip:String, expires:Date)]()
    func displayedFinding(_ host:String, now:Date = Date()) -> Finding {
        let current=finding(host)
        let service=Self.service(host)
        if current.missingEvidence, !proxy.proxyOnly, online, directProbeAllowed,
           let last=verifiedExit[host], now < last.expires,
           last.ip == proxy.expectedIP(service), proxy.isOpen(service,at:now) {
            return .rechecking
        }
        guard running, online, directProbeAllowed, let (old,stamp)=previous[host],
              (0..<Self.maxAge).contains(now.timeIntervalSince(stamp)) else {return current}
        if current == .waiting {return old}
        return current.verdict.rawValue > old.verdict.rawValue ? current : old
    }
    func displayed(_ hosts:[String], now:Date = Date()) -> Recommendation {
        let verdict = Recommendation.summarize(hosts.map {displayedFinding($0,now:now).verdict})
        if verdict == .clear && !proxy.expected.isEmpty && hosts.contains(where:{!proxy.isOpen(Self.service($0),at:now)}) {return .caution}
        return verdict
    }
    func activeProxyHosts() -> [String] {
        var seen = Set<String>()
        var hosts = [String]()
        func appendHost(_ raw: String) {
            let h = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !h.isEmpty else { return }
            let key = h.lowercased()
            if seen.insert(key).inserted { hosts.append(h) }
        }
        if let plan = proxy.plan {
            if plan.CommonPaused != true {
                appendHost(plan.Common.Host)
            }
            for svc in ProxyClient.services {
                if let indiv = plan.Profiles[svc] {
                    appendHost(indiv.Endpoint.Host)
                }
            }
        }
        if hosts.isEmpty && !proxy.expected.isEmpty {
            appendHost(proxy.expected)
        }
        return hosts
    }
    var proxyExclusionTargets: [String] {
        var seen = Set<String>()
        var targets = [String]()
        func appendTarget(_ raw: String) {
            let clean = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !clean.isEmpty else { return }
            let lower = clean.lowercased()
            if lower == "localhost" || lower.hasPrefix("127.") || lower == "::1" { return }
            if seen.insert(lower).inserted { targets.append(clean) }
        }
        for host in activeProxyHosts() { appendTarget(host) }
        if !proxy.expected.isEmpty { appendTarget(proxy.expected) }
        if let plan = proxy.plan {
            for svc in ProxyClient.services {
                if let indiv = plan.Profiles[svc], !indiv.Expected.isEmpty {
                    appendTarget(indiv.Expected)
                }
            }
        }
        return targets
    }
    var proxyRoutedViaVPN: Bool {
        guard proxy.ready, online else { return false }
        return activeProxyHosts().contains(where: { checkHostViaVPN($0) })
    }
    func copyProxyExclusionIPs() {
        let targets = proxyExclusionTargets
        guard !targets.isEmpty else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(targets.joined(separator: "\n"), forType: .string)
        proxyIPsCopied = true
        DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) { [weak self] in
            self?.proxyIPsCopied = false
        }
    }
    func isCheckStale(now: Date = Date()) -> Bool {
        !running && lastCheckedAt != nil && fresh.isEmpty
    }
    func proxyHealth(for selectedHosts: [String]? = nil) -> ProxyHealth {
        guard proxy.ready else { return .ok }
        let hosts = selectedHosts ?? monitoredHosts
        var sawAuth = false
        var reached = 0
        var failed = 0
        var sawReputation = false
        for host in hosts {
            guard let row = rows[host] else { continue }
            guard fresh.contains(host) || (lastCheckedAt != nil && !running) else { continue }
            let d = row.Detail
            if d.contains("логин или пароль") || d.contains("авторизации SOCKS") {
                sawAuth = true
            } else if !row.IP.isEmpty {
                reached += 1
                let f = row.finding(now: policyDate())
                if d.hasPrefix("IP123:") || f == .trustUnavailable || f == .riskUnavailable || f == .infoUnavailable {
                    sawReputation = true
                }
            } else if row.Status != "measuring" {
                failed += 1
            }
        }
        if sawAuth { return .authError }
        if failed > 0 && reached == 0 { return .unreachable }
        if failed > 0 && reached > 0 { return .degraded }
        if sawReputation && reached > 0 { return .reputationOnly }
        return .ok
    }
    func diagnosticChain(for selectedHosts: [String]) -> [DiagnosticChainStep] {
        var steps = [DiagnosticChainStep]()
        steps.append(DiagnosticChainStep(
            id: "internet",
            title: "Интернет",
            detail: online ? "Подключён" : "Нет подключения к сети",
            state: online ? .ok : .bad
        ))
        if !proxy.expected.isEmpty || proxy.ready {
            let vpn = activeVPNName()
            let viaVPN = proxyRoutedViaVPN
            if viaVPN {
                let label = vpn.isEmpty ? "VPN" : vpn
                steps.append(DiagnosticChainStep(
                    id: "route",
                    title: "Маршрут к прокси",
                    detail: "Через \(label) (двойной хоп) — добавьте IP прокси в исключения",
                    state: .warn
                ))
            } else if !vpn.isEmpty {
                steps.append(DiagnosticChainStep(
                    id: "route",
                    title: "Маршрут к прокси",
                    detail: "В обход \(vpn)",
                    state: .ok
                ))
            } else {
                steps.append(DiagnosticChainStep(
                    id: "route",
                    title: "Маршрут к прокси",
                    detail: "Напрямую",
                    state: .ok
                ))
            }

            let health = proxyHealth(for: selectedHosts)
            let reachedIPs = selectedHosts.compactMap { rows[$0]?.IP }.filter { !$0.isEmpty }
            let proxyStep: DiagnosticChainStep
            if !proxy.ready {
                proxyStep = DiagnosticChainStep(id: "proxy", title: "Связь с прокси", detail: "Релей не запущен", state: .bad)
            } else if health == .authError {
                proxyStep = DiagnosticChainStep(id: "proxy", title: "Связь с прокси", detail: "Не подошёл логин или пароль", state: .bad)
            } else if health == .unreachable {
                proxyStep = DiagnosticChainStep(id: "proxy", title: "Связь с прокси", detail: "Не ответил (тайм-аут)", state: .bad)
            } else if health == .degraded {
                let ipNote = reachedIPs.first.map { " (\($0))" } ?? ""
                proxyStep = DiagnosticChainStep(id: "proxy", title: "Связь с прокси", detail: "Отвечает с обрывами\(ipNote)", state: .warn)
            } else if running && reachedIPs.isEmpty {
                proxyStep = DiagnosticChainStep(id: "proxy", title: "Связь с прокси", detail: "Проверяем…", state: .pending)
            } else if let firstIP = reachedIPs.first {
                proxyStep = DiagnosticChainStep(id: "proxy", title: "Связь с прокси", detail: "Отвечает (\(firstIP))", state: .ok)
            } else {
                proxyStep = DiagnosticChainStep(id: "proxy", title: "Связь с прокси", detail: "Ещё не проверялся", state: .neutral)
            }
            steps.append(proxyStep)
        }

        var okHostLabels = [String]()
        var failHostLabels = [String]()
        for host in selectedHosts {
            guard let row = rows[host] else { continue }
            if !row.IP.isEmpty {
                okHostLabels.append(Self.label(host))
            } else if row.Status != "measuring" {
                let reason = row.Detail.contains("тайм-аут") ? "тайм-аут" : "не ответил"
                failHostLabels.append("\(Self.label(host)): \(reason)")
            }
        }
        if failHostLabels.isEmpty && !okHostLabels.isEmpty {
            steps.append(DiagnosticChainStep(
                id: "services",
                title: "Сервисы ИИ",
                detail: selectedHosts.count == 1 ? "\(Self.label(selectedHosts[0])) отвечает" : "Все домены отвечают",
                state: .ok
            ))
        } else if !failHostLabels.isEmpty && !okHostLabels.isEmpty {
            steps.append(DiagnosticChainStep(
                id: "services",
                title: "Сервисы ИИ",
                detail: "Ответили: \(okHostLabels.joined(separator: ", ")) · Сбой: \(failHostLabels.joined(separator: ", "))",
                state: .warn
            ))
        } else if !failHostLabels.isEmpty {
            steps.append(DiagnosticChainStep(
                id: "services",
                title: "Сервисы ИИ",
                detail: "Не ответили через прокси",
                state: .bad
            ))
        } else {
            steps.append(DiagnosticChainStep(
                id: "services",
                title: "Сервисы ИИ",
                detail: running ? "Проверяем…" : "Нет свежей проверки",
                state: running ? .pending : .neutral
            ))
        }

        if okHostLabels.isEmpty {
            steps.append(DiagnosticChainStep(
                id: "reputation",
                title: "Оценка репутации",
                detail: running ? "Ожидает ответа прокси…" : "Не проверена (нет ответа прокси)",
                state: .neutral
            ))
        } else {
            let now = policyDate()
            let repFindings = selectedHosts.compactMap { h -> Finding? in
                guard let r = rows[h], !r.IP.isEmpty else { return nil }
                return r.finding(now: now)
            }
            if repFindings.contains(where: { $0.verdict == .avoid }) {
                let worst = repFindings.max { $0.rawValue < $1.rawValue }!
                steps.append(DiagnosticChainStep(id: "reputation", title: "Оценка репутации", detail: worst.shortReason, state: .bad))
            } else if repFindings.contains(where: { $0 == .trustUnavailable || $0 == .riskUnavailable || $0 == .infoUnavailable }) {
                steps.append(DiagnosticChainStep(
                    id: "reputation",
                    title: "Оценка репутации",
                    detail: "Сервис оценки временно не ответил — ИИ работают",
                    state: .warn
                ))
            } else if repFindings.allSatisfy({ $0 == .clear }) {
                steps.append(DiagnosticChainStep(id: "reputation", title: "Оценка репутации", detail: "Подтверждена (низкий риск)", state: .ok))
            } else if let worst = repFindings.max(by: { $0.rawValue < $1.rawValue }) {
                steps.append(DiagnosticChainStep(id: "reputation", title: "Оценка репутации", detail: worst.shortReason, state: worst == .waiting ? .pending : .warn))
            }
        }
        return steps
    }
    func friendlyIssue(for selectedHosts:[String]) -> String? {
        var sawAuth = false
        var sawTimeout = false
        var sawIP123 = false
        var reachedAny = false
        var failedLabels = [String]()
        for host in selectedHosts {
            if let row = rows[host], !row.IP.isEmpty { reachedAny = true }
            let f = finding(host)
            guard f.missingEvidence, let row = rows[host] else { continue }
            let d = row.Detail
            if d.contains("логин или пароль") || d.contains("авторизации SOCKS") {
                sawAuth = true
            } else if d.contains("тайм-аут") || d.contains("Истекло время") {
                sawTimeout = true
                if row.IP.isEmpty { failedLabels.append(Self.label(host)) }
            } else if d.hasPrefix("IP123:") || (!row.IP.isEmpty && (f == .trustUnavailable || f == .riskUnavailable || f == .infoUnavailable)) {
                sawIP123 = true
            }
        }
        if sawAuth {
            return "Не подошёл логин или пароль прокси. Проверьте настройки прокси."
        }
        if sawTimeout {
            let vpn = activeVPNName()
            if proxyRoutedViaVPN {
                let label = vpn.isEmpty ? "VPN" : vpn
                if reachedAny && !failedLabels.isEmpty {
                    return "Не ответил \(failedLabels.joined(separator: ", ")). Прокси идёт через \(label) (двойной хоп) — добавьте IP прокси в исключения."
                }
                return "Прокси не ответил. Трафик идёт через \(label) (двойной хоп) — выключите VPN на минуту для проверки или добавьте IP прокси в исключения."
            }
            if reachedAny && !failedLabels.isEmpty {
                return "Прокси отвечает, но не ответил \(failedLabels.joined(separator: ", ")). Повторите проверку через минуту."
            }
            return "Прокси не ответил. Проверьте интернет или повторите проверку позже."
        }
        if sawIP123 {
            return "Прокси работает, но сервис проверки репутации временно не ответил."
        }
        return nil
    }
    func shortIssue(for selectedHosts:[String]) -> String? {
        var sawAuth = false
        var sawTimeout = false
        var sawIP123 = false
        var reachedAny = false
        for host in selectedHosts {
            if let row = rows[host], !row.IP.isEmpty { reachedAny = true }
            let f = finding(host)
            guard f.missingEvidence, let row = rows[host] else { continue }
            let d = row.Detail
            if d.contains("логин или пароль") || d.contains("авторизации SOCKS") {
                sawAuth = true
            } else if d.contains("тайм-аут") || d.contains("Истекло время") {
                sawTimeout = true
            } else if d.hasPrefix("IP123:") || (!row.IP.isEmpty && (f == .trustUnavailable || f == .riskUnavailable || f == .infoUnavailable)) {
                sawIP123 = true
            }
        }
        if sawAuth { return "Не подошёл логин или пароль прокси" }
        if sawTimeout {
            if proxyRoutedViaVPN {
                let vpn = activeVPNName()
                let label = vpn.isEmpty ? "VPN" : vpn
                return reachedAny ? "Частичный тайм-аут · через \(label)" : "Прокси не ответил · через \(label)"
            }
            return reachedAny ? "Частичный тайм-аут домена" : "Прокси не ответил"
        }
        if sawIP123 { return "Прокси работает · не ответила оценка репутации" }
        return nil
    }
    func copyDiagnosticReport() {
        let ver = (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String) ?? "unknown"
        let mode = proxy.expected.isEmpty ? "Только наблюдение" : (proxy.proxyOnly ? "Только прокси" : "Защита по IP")
        let proxyState = proxy.paused ? "на паузе" : (proxy.expected.isEmpty ? "выключен" : (proxy.ready ? "подключён" : "нет соединения"))
        let iface = RuntimePAC.primaryInterface()
        let vpn = RuntimePAC.hasActiveVPN() ? (proxyRoutedViaVPN ? "активен (прокси через VPN — двойной хоп)" : "активен (прокси в обход VPN)") : "нет"
        var lines = [
            "AI Exit Guard \(ver) (macOS)",
            "Время: \(iso.string(from: Date()))",
            "Режим: \(mode) · Прокси: \(proxyState)",
            "Сеть: \(online ? "онлайн" : "офлайн") · Интерфейс: \(iface.isEmpty ? "—" : iface) · VPN: \(vpn)"
        ]
        if !note.isEmpty { lines.append("Заметка: \(note)") }
        lines.append("")
        for host in monitoredHosts {
            if let r = rows[host] {
                let f = finding(host)
                var parts = [
                    "\(host):",
                    "status=\(r.Status)",
                    "verdict=\(f.shortReason)"
                ]
                if !r.IP.isEmpty { parts.append("ip=\(r.IP)") }
                if !r.AssessmentIP.isEmpty && r.AssessmentIP != r.IP { parts.append("assessmentIP=\(r.AssessmentIP)") }
                if let tc = r.TraceCountry, !tc.isEmpty { parts.append("traceCountry=\(tc)") }
                if !r.Country.isEmpty { parts.append("ipinfoCountry=\(r.Country)") }
                if let t = r.Trust { parts.append(String(format: "trust=%.1f", t)) }
                if let rk = r.Risk { parts.append(String(format: "risk=%.1f", rk)) }
                if !r.Detail.isEmpty { parts.append("detail=\(r.Detail)") }
                if !r.RiskDetail.isEmpty { parts.append("riskDetail=\(r.RiskDetail)") }
                if !r.InfoDetail.isEmpty { parts.append("infoDetail=\(r.InfoDetail)") }
                if !r.Checked.isEmpty { parts.append("checked=\(r.Checked)") }
                lines.append(parts.joined(separator: " | "))
            } else {
                lines.append("\(host): нет данных")
            }
        }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(lines.joined(separator: "\n"), forType: .string)
        reportCopied = true
        DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) { [weak self] in
            self?.reportCopied = false
        }
    }
    func copyDiagReportID() {
        guard !diagReportID.isEmpty else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(diagReportID, forType: .string)
        diagCodeCopied = true
        DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) { [weak self] in
            self?.diagCodeCopied = false
        }
    }
    private func buildDiagUIState() -> [String: Any] {
        let mode = proxy.expected.isEmpty ? "observe" : (proxy.proxyOnly ? "proxy-only" : "guarded")
        let proxyState = proxy.paused ? "paused" : (proxy.expected.isEmpty ? "off" : (proxy.ready ? "connected" : "disconnected"))
        var hostRows: [[String: Any]] = []
        for host in monitoredHosts {
            if let r = rows[host] {
                let f = finding(host)
                var item: [String: Any] = [
                    "host": host,
                    "status": r.Status,
                    "verdict": f.shortReason,
                    "ip": r.IP,
                    "country": r.Country,
                    "detail": r.Detail,
                    "riskDetail": r.RiskDetail,
                    "infoDetail": r.InfoDetail,
                    "checked": r.Checked
                ]
                if let tc = r.TraceCountry { item["traceCountry"] = tc }
                if let t = r.Trust { item["trust"] = t }
                if let rk = r.Risk { item["risk"] = rk }
                hostRows.append(item)
            }
        }
        return [
            "mode": mode,
            "proxyState": proxyState,
            "online": online,
            "directProbeAllowed": directProbeAllowed,
            "primaryInterface": RuntimePAC.primaryInterface(),
            "vpnActive": RuntimePAC.hasActiveVPN(),
            "proxyRoutedViaVPN": proxyRoutedViaVPN,
            "systemDNSEnabled": systemDNSEnabled,
            "systemDNSState": systemDNSState.label,
            "antigravityPatch": antigravity.state,
            "managesDomains": proxy.managesDomains,
            "routeWarning": proxy.routeWarning,
            "note": note,
            "hosts": hostRows
        ]
    }
    func runDiagnostics(_ action: String) {
        guard !diagBusy else { return }
        guard let guardURL = Bundle.main.resourceURL?.appendingPathComponent("guard") else {
            diagState = "error"
            diagDetail = "Модуль диагностики недоступен."
            return
        }
        diagBusy = true
        if action == "send" {
            diagState = "sending"
            diagReportID = ""
            diagDetail = ""
        }
        let ver = (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String) ?? "unknown"
        let payloadObj: [String: Any] = [
            "appVersion": ver,
            "userNote": diagNote,
            "contact": diagContact,
            "uiState": buildDiagUIState()
        ]
        let inputData = (try? JSONSerialization.data(withJSONObject: payloadObj)) ?? Data()
        let sockPath = proxy.activitySocket
        let subCmd = action == "send" ? "diag-send" : "diag-collect"

        struct DiagRes: Decodable {
            let state: String
            let reportId: String?
            let detail: String?
            let reportJson: String?
            let rc: Int?
        }

        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            var env: [String: String]? = nil
            if let sockPath {
                var e = ProcessInfo.processInfo.environment
                e["AI_GUARD_ACTIVITY_SOCKET"] = sockPath
                env = e
            }
            var decoded: DiagRes?
            if let res = runBoundedProcess(
                executableURL: guardURL,
                arguments: [subCmd],
                environment: env,
                stdin: inputData,
                timeout: 30
            ), !res.timedOut {
                decoded = try? JSONDecoder().decode(DiagRes.self, from: res.stdout)
            }

            DispatchQueue.main.async {
                guard let self else { return }
                self.diagBusy = false
                let reportJSON = decoded?.reportJson ?? ""
                if !reportJSON.isEmpty { self.lastDiagJSON = reportJSON }
                if action == "send" {
                    if decoded?.state == "sent", let rid = decoded?.reportId, !rid.isEmpty {
                        self.diagState = "sent"
                        self.diagReportID = rid
                        self.diagDetail = ""
                    } else {
                        self.diagState = "error"
                        self.diagReportID = ""
                        self.diagDetail = (decoded?.detail?.isEmpty == false)
                            ? (decoded?.detail ?? "")
                            : "Не удалось отправить отчёт. Сохраните или скопируйте файл вручную."
                    }
                } else if action == "copy" {
                    let text = !reportJSON.isEmpty ? reportJSON : (!self.lastDiagJSON.isEmpty ? self.lastDiagJSON : "")
                    if !text.isEmpty {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(text, forType: .string)
                        self.reportCopied = true
                        if self.diagState != "sent" { self.diagDetail = "Полный отчёт скопирован в буфер." }
                        DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) { [weak self] in
                            self?.reportCopied = false
                        }
                    } else {
                        self.copyDiagnosticReport()
                    }
                } else if action == "save" {
                    let text = !reportJSON.isEmpty ? reportJSON : self.lastDiagJSON
                    guard !text.isEmpty else {
                        self.diagDetail = "Не удалось собрать отчёт для сохранения."
                        return
                    }
                    let panel = NSSavePanel()
                    panel.title = "Сохранить диагностику AI Exit Guard"
                    let fmt = DateFormatter()
                    fmt.dateFormat = "yyyyMMdd-HHmmss"
                    panel.nameFieldStringValue = "ai-exit-guard-diag-\(fmt.string(from: Date())).json"
                    if panel.runModal() == .OK, let url = panel.url {
                        do {
                            try text.write(to: url, atomically: true, encoding: .utf8)
                            if self.diagState != "sent" { self.diagDetail = "Отчёт сохранён в файл." }
                        } catch {
                            self.diagDetail = "Не удалось сохранить файл."
                        }
                    }
                }
            }
        }
    }
    func explanation(for selectedHosts:[String])->String {
        if !online {return "Подключитесь к интернету. Проверка начнётся автоматически."}
        if !directProbeAllowed && !proxy.expected.isEmpty {return "Маршрут прокси не подтверждён. Проверьте подключение в настройках Guard."}
        if !directProbeAllowed {return "Системный прокси мешает проверить подключение. Отложите вход."}

        if let region=rows[Monitor.googleHost]?.TraceCountry,
           selectedHosts.contains(Monitor.googleHost),fresh.contains(Monitor.googleHost),finding(Monitor.googleHost) == .unsupportedCountry {
            let name = Locale(identifier:"ru").localizedString(forRegionCode:region) ?? region
            return "Google определяет страну: \(name). Выберите другой прокси для Antigravity."
        }
        let worst=selectedHosts.map {displayedFinding($0)}.max { $0.rawValue < $1.rawValue } ?? .waiting
        if worst == .clear && displayed(selectedHosts) == .caution {
            return "Guard ждёт подтверждения прокси. Доступ откроется после проверки."
        }
        if worst.missingEvidence {
            if running {
                return proxy.proxyOnly ? "Проверяем адрес повторно. Прокси продолжает работать." : "Дождитесь окончания проверки."
            }
            if let friendly = friendlyIssue(for: selectedHosts) {
                return friendly
            }
            if !proxy.expected.isEmpty, selectedHosts.contains(where:{!proxy.isOpen(Self.service($0))}) {
                return "Ждём подтверждения адреса. Guard сам откроет доступ к сервису после успешной проверки."
            }
            if proxy.proxyOnly {
                if retryAt != nil {return "Проверяем адрес повторно. Прокси продолжает работать."}
                return "Оценка адреса пока недоступна. Прокси продолжает работать."
            }
        }
        return worst.explanation
    }
    var overall:Recommendation {Recommendation.summarize(monitoredHosts.map(route))}
    static func label(_ host:String) -> String {
        switch host {
        case googleHost: return "Antigravity"
        case "claude.ai": return "Сайт Claude"
        case "api.anthropic.com": return "API Claude"
        case "chatgpt.com": return "Сайт ChatGPT"
        default: return "API ChatGPT"
        }
    }
    var advice:String {
        if !online {return "Нет интернета. Проверка продолжится после подключения."}
        if !directProbeAllowed {return "Включён системный прокси. Его маршрут проверить не удалось."}
        if !note.isEmpty && fresh.isEmpty {return note}
        let findings=monitoredHosts.map { ($0, finding($0)) }
        guard let worst=findings.max(by:{ $0.1.rawValue < $1.1.rawValue }) else {return ""}
        if overall == .clear {
            if !proxy.expected.isEmpty && !proxy.allowsTraffic() {return "Доступ через Guard закрыт. Ждём подтверждения проверки."}
            return "IP123 подтвердил хорошую репутацию и доверие для всех сервисов."
        }
        if worst.1 == .waiting && running {return "Дождитесь окончания проверки перед входом."}
        if findings.allSatisfy({$0.1 == worst.1}) {return worst.1.explanation}
        return Self.label(worst.0)+" · "+worst.1.explanation
    }
    private var lastOpenServices=Set<String>()
    func tick(now:Date = Date()) {
        updateProxy()
        let openServices=Set(ProxyClient.services.filter {proxy.isOpen($0,at:now)})
        if lastOpenServices != openServices {
            lastOpenServices=openServices
            objectWillChange.send()
            changed?()
        }
        guard directProbeAllowed else {return}
        let current=fresh.filter { host in
            guard let raw=rows[host]?.Checked,let time=iso.date(from:raw) else{return false}
            return (0..<Self.maxAge).contains(now.timeIntervalSince(time))
        }
        if current != fresh {fresh=current;changed?()}
        let elapsed=now.timeIntervalSince(lastAttempt)
        // A stalled monitor provides no new evidence. Existing relay leases
        // retain their original expiry and the next check runs automatically.
        if running && elapsed>110 {
            invalidate("Проверяем соединение повторно.",closeAll:false)
            if online {
                setRetry(now.addingTimeInterval(recoveryDelay))
                recoveryDelay=nextRecoveryDelay(recoveryDelay)
                changed?()
            }
        }
        if running && elapsed<0 {invalidate("Время системы изменилось.")}
        // Start earlier for pinned routes to leave room for a timeout and retry.
        let interval = proxy.expected.isEmpty ? Self.refreshInterval : 90
        guard online, !running else {return}
        if let retryAt {
            guard now >= retryAt else {return}
            if proxy.proxyOnly && advisoryRetriesLeft > 0 {advisoryRetriesLeft -= 1}
            startCheck()
        } else if !proxy.proxyOnly && (elapsed>=interval || elapsed<0) {check()}
    }
    private func setRetry(_ date: Date?) {
        retryAt = date
        nextRetryAt = date
    }
    private var process: Process?
    private var generation = 0
    private var notified = Set<String>()
    private let legacy = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent("Library/LaunchAgents/local.aiexitguard.menu.plist")
    func invalidate(_ message:String, closeAll:Bool=true) {
        setRetry(nil)
        if closeAll {verifiedExit.removeAll();proxy.setLease(0)}
        generation += 1
        if let p=process,p.isRunning {p.terminate()}
        process=nil;previous.removeAll();fresh.removeAll();received.removeAll();notified.removeAll();running=false;note=message;changed?()
    }
    func check() {
        guard !running else {return}
        advisoryRetriesLeft = 4
        recoveryDelay=5
        startCheck(forceReputation: false)
    }
    func checkManual() {
        guard !running else {return}
        advisoryRetriesLeft = 4
        recoveryDelay=5
        startCheck(forceReputation: true)
    }
    private func nextRecoveryDelay(_ current:TimeInterval) -> TimeInterval {
        if current < 10 { return 10 }
        if current < 30 { return 30 }
        return 60
    }
    private func startCheck(forceReputation: Bool = false) {
        updateProxy()
        guard online, directProbeAllowed, !running else{return}
        setRetry(nil)
        previous.removeAll()
        for host in fresh {
            if let row=rows[host], let stamp=iso.date(from:row.Checked) {previous[host]=(finding(host),stamp)}
        }
        generation += 1; received.removeAll();note="";lastAttempt=Date();running=true;changed?()
        let token=generation
        let p=Process(), output=Pipe()
        p.executableURL=Bundle.main.resourceURL!.appendingPathComponent("guard")
        p.standardOutput=output
        if forceReputation {
            var env = ProcessInfo.processInfo.environment
            env["AI_GUARD_FORCE_REPUTATION"] = "1"
            p.environment = env
        }
        do {
            let input = try proxy.expected.isEmpty ? nil : proxy.monitorInput(for:p)
            try p.run()
            if let (pipe, data) = input {
                defer { try? pipe.fileHandleForWriting.close() }
                try pipe.fileHandleForWriting.write(contentsOf:data + Data([10]))
            }
        } catch {if p.isRunning {p.terminate()};proxy.setLease(0);fresh.removeAll();running=false;note="Не удалось запустить проверку";changed?();return}
        process=p
        DispatchQueue.global(qos:.utility).async { [weak self] in
            var buffer=Data()
            while true {
                let part=output.fileHandleForReading.availableData
                if part.isEmpty {break}
                buffer.append(part)
                while let end=buffer.firstIndex(of:10) {
                    let line=Data(buffer[..<end]);buffer.removeSubrange(...end)
                    if let r=try? JSONDecoder().decode(Reading.self,from:line) {
                        DispatchQueue.main.async { [weak self] in
                            guard let self=self, self.generation==token else{return}
                            guard self.monitoredHosts.contains(r.Host) else{return}
                            let firstReading = !self.received.contains(r.Host)
                            self.rows[r.Host]=r;self.received.insert(r.Host)
                            if let date=self.iso.date(from:r.Checked),(0..<Self.maxAge).contains(Date().timeIntervalSince(date)) {self.fresh.insert(r.Host)} else {self.fresh.remove(r.Host)}
                            if firstReading, self.fresh.contains(r.Host), !r.IP.isEmpty, let stamp=self.iso.date(from:r.Checked) {
                                self.history.observe(r.Host,ip:r.IP,at:stamp)
                            }
                            let reason = self.finding(r.Host)
                            if reason != .clear && !reason.missingEvidence {
                                self.verifiedExit.removeValue(forKey:r.Host)
                            }
                            let highRisk = reason.verdict == .avoid
                            if highRisk {if self.proxy.plan != nil {self.proxy.setServiceLease(Self.service(r.Host),0)} else {self.proxy.setLease(0)}}
                            // Every member of this group must have a final, fresh reading
                            // in this generation. Slow checks for other providers are independent.
                            if self.proxy.plan != nil, reason == .clear, r.infoFinished {
                                let service=Self.service(r.Host)
                                let deadline=self.serviceDeadline(group:Self.serviceHosts(service),success:true)
                                if deadline>0 {self.proxy.setServiceLease(service,deadline)}
                            }
                            self.changed?()
                            if self.fresh.contains(r.Host),highRisk,self.notified.insert(r.Host).inserted {
                                self.notify(Self.label(r.Host)+" · "+reason.friendlyExplanation)
                            } else if !highRisk && r.infoFinished { self.notified.remove(r.Host) }
                        }
                    }
                }
            }
            p.waitUntilExit()
            DispatchQueue.main.async { [weak self] in
                guard let self=self,self.generation==token else{return}
                self.running=false;self.process=nil
                self.fresh.formIntersection(self.received)
                if p.terminationStatus == 0 {
                    for host in self.fresh {
                        if self.finding(host).verdict == .clear, let row=self.rows[host] {
                            self.history.approve(host,ip:row.IP,at:Date())
                            if row.infoFinished, row.IP == self.proxy.expectedIP(Self.service(host)),
                               let stamp=self.iso.date(from:row.Checked) {
                                self.verifiedExit[host]=(row.IP,stamp.addingTimeInterval(Self.maxAge))
                            }
                        }
                    }
                }
                // Only a complete, current assessment may reopen access after a red result.
                if self.proxy.plan != nil {
                    for service in ProxyClient.services {
                        let group=Self.serviceHosts(service)
                        let deadline=self.serviceDeadline(group:group,success:p.terminationStatus==0)
                        if deadline>0 || group.contains(where:{self.finding($0).verdict == .avoid}) {self.proxy.setServiceLease(service,deadline)}
                    }
                } else if !self.proxy.expected.isEmpty {
                    let deadline = self.leaseDeadline(success:p.terminationStatus == 0)
                    if deadline > 0 || self.overall == .avoid { self.proxy.setLease(deadline) }
                }
                if self.received.count != self.monitoredHosts.count || p.terminationStatus != 0 {self.note="Часть результатов недоступна"}
                let missing = self.monitoredHosts.contains { self.finding($0).missingEvidence }
                if !self.received.isEmpty || p.terminationStatus == 0 {
                    let newest = self.received.compactMap { self.rows[$0]?.Checked }.compactMap { self.iso.date(from: $0) }.max()
                    self.lastCheckedAt = newest ?? Date()
                }
                self.lastCheckHadIssue = missing || p.terminationStatus != 0 || self.monitoredHosts.contains { self.finding($0).verdict != .clear }
                if missing || p.terminationStatus != 0 {
                    if !self.proxy.proxyOnly || self.advisoryRetriesLeft > 0 {
                        self.setRetry(Date().addingTimeInterval(self.recoveryDelay))
                        self.recoveryDelay=self.nextRecoveryDelay(self.recoveryDelay)
                    } else {
                        self.setRetry(Date().addingTimeInterval(300))
                    }
                } else {self.recoveryDelay=5}
                self.changed?()
            }
        }
    }
    func setIPProtection(_ enabled:Bool) {
        if proxy.ready {
            setProxyOnly(!enabled)
        } else {
            proxy.setIPProtectionPreference(enabled)
            changed?()
        }
    }
    func setProxyOnly(_ enabled:Bool) {
        guard proxy.proxyOnly != enabled else{return}
        var deadlines=[String:Int64]()
        if !enabled {
            for service in ProxyClient.services {
                deadlines[service]=serviceDeadline(group:Self.serviceHosts(service),success:true)
            }
        }
        guard proxy.setProxyOnly(enabled,deadlines:deadlines) else{return}
        // The routing endpoints are unchanged. Keep the relay's original deadlines
        // while checking the same endpoints again, without granting extra time.
        invalidate("",closeAll:false)
        if !enabled {check()}
    }
    func serviceDeadline(group:[String],success:Bool)->Int64 {
        guard success,online,directProbeAllowed else{return 0}
        let stamps=group.compactMap { h -> Date? in
            guard fresh.contains(h),received.contains(h),finding(h).verdict == .clear, let r=rows[h],
                  r.IP==proxy.expectedIP(Self.service(h)),r.infoFinished else{return nil}
            return iso.date(from:r.Checked)
        }
        guard stamps.count==group.count,let first=stamps.min() else{return 0}
        let end=first.addingTimeInterval(Self.maxAge)
        return end>Date() ? Int64(end.timeIntervalSince1970) : 0
    }
    func leaseDeadline(success:Bool) -> Int64 {
        guard success, online, directProbeAllowed, !proxy.expected.isEmpty,
              fresh == Set(Self.hosts), received == fresh, overall == .clear else { return 0 }
        let stamps = Self.hosts.compactMap { host -> Date? in
            guard let row=rows[host], row.IP == proxy.expected, row.infoFinished else { return nil }
            return iso.date(from:row.Checked)
        }
        guard stamps.count==Self.hosts.count, let oldest=stamps.min() else { return 0 }
        let end=oldest.addingTimeInterval(Self.maxAge)
        return end > Date() ? Int64(end.timeIntervalSince1970) : 0
    }
    func notify(_ text:String) {
        let n=UNMutableNotificationContent();n.title="AI Exit Guard";n.body=text
        UNUserNotificationCenter.current().add(UNNotificationRequest(identifier:text,content:n,trigger:nil))
    }
    func readPermissions() {
        UNUserNotificationCenter.current().getNotificationSettings { settings in
            DispatchQueue.main.async {
                switch settings.authorizationStatus {
                case .authorized,.provisional:self.notificationState="Разрешены"
                case .denied:self.notificationState="Выключены"
                default:self.notificationState="Можно включить"
                }
            }
        }
        if FileManager.default.fileExists(atPath:legacy.path) {loginState="Включён";return}
        switch SMAppService.mainApp.status {
        case .enabled:loginState="Включён"
        case .requiresApproval:loginState="Нужно разрешение"
        default:loginState="Выключен"
        }
    }
    func notifications() {
        if notificationState=="Выключены" {
            NSWorkspace.shared.open(URL(string:"x-apple.systempreferences:com.apple.Notifications-Settings.extension")!)
        } else if notificationState=="Разрешены" {notify("Проверочное уведомление")}
        else { UNUserNotificationCenter.current().requestAuthorization(options:[.alert,.sound]) {_,_ in DispatchQueue.main.async {self.readPermissions()}} }
    }
    func login() {
        if loginState=="Выключен" {
            do {try SMAppService.mainApp.register()} catch {note="Скопируйте приложение в Программы и включите автозапуск в настройках macOS"}
            readPermissions()
        } else {SMAppService.openSystemSettingsLoginItems()}
    }
}

// Patches the Antigravity eligibility gate through the bundled helper.
// State comes from `guard antigravity-status|patch|restore|check-update|update`,
// one JSON line each.
final class AntigravityPatch:ObservableObject {
    struct TargetReport:Decodable,Equatable {
        let id:String
        let name:String
        let state:String
        let path:String?
        let version:String?
        let detail:String?
    }
    struct Report:Decodable {
        let state:String
        let path:String?
        let version:String?
        let detail:String?
        let rc:Int?
        let engine:String?
        let engineAt:String?
        let update:String?
        let commit:String?
        let targets:[TargetReport]?
    }
    @Published private(set) var state="unknown"
    @Published private(set) var version=""
    @Published private(set) var detail=""
    @Published private(set) var actionError=""
    @Published private(set) var busy=false
    @Published private(set) var update=""
    @Published private(set) var updateDetail=""
    @Published private(set) var engineAt=""
    @Published private(set) var targets:[TargetReport]=[]
    private var generation=0

    var title:String {
        switch state {
        case "patched": return "Пропатчен"
        case "partial": return "Пропатчен частично"
        case "unpatched": return "Не пропатчен"
        case "missing": return "Antigravity не найден"
        case "unsupported": return "Версия не поддерживается"
        case "working": return "Патчим…"
        case "restoring": return "Восстанавливаем…"
        case "error": return "Ошибка"
        default: return "Проверяем…"
        }
    }
    var symbol:String {
        switch state {
        case "patched": return "checkmark.seal.fill"
        case "unpatched","partial": return "exclamationmark.triangle.fill"
        case "missing","unsupported": return "questionmark.circle"
        case "error": return "xmark.octagon.fill"
        default: return "hourglass"
        }
    }
    var tint:Color {
        switch state {
        case "patched": return VectraTheme.teal
        case "unpatched","partial": return VectraTheme.warning
        case "error": return VectraTheme.dangerText
        default: return VectraTheme.textMuted
        }
    }
    var subtitle:String {
        if state=="patched" || state=="partial" || state=="unpatched" {
            let parts = targets.map { t -> String in
                let label:String
                switch t.state {
                case "patched": label = "\(t.name) ✓"
                case "unpatched": label = "\(t.name) — не пропатчен"
                case "unsupported": label = "\(t.name) — не поддерживается"
                default: label = "\(t.name) — ошибка"
                }
                if targets.count == 1, let v = t.version, !v.isEmpty {
                    return "\(t.name) \(v)"
                }
                return label
            }
            if !parts.isEmpty {
                let summary = parts.joined(separator: " · ")
                if targets.count > 1 && !version.isEmpty {
                    return "\(summary) · \(version)"
                }
                return summary
            }
            return version.isEmpty ? "" : "Antigravity \(version)"
        }
        return detail.isEmpty ? "Патч доступа к аккаунту Google" : detail
    }
    var canPatch:Bool { !busy && (state=="unpatched" || state=="partial" || state=="error" || state=="unsupported") }
    var canRestore:Bool { !busy && (state=="patched" || state=="partial") }
    var updateNote:String {
        switch update {
        case "available": return "Доступно обновление патчера"
        case "current": return "Патчер актуален"
        case "installed": return engineAt.isEmpty ? "Патчер обновлён" : "Патчер обновлён \(engineAt)"
        case "error": return updateDetail.isEmpty ? "Не удалось проверить обновление" : updateDetail
        case "working": return "Скачиваем патчер…"
        default: return ""
        }
    }
    var canInstallUpdate:Bool { !busy && update=="available" }

    func refresh() { run("status") }
    func apply() { run("patch") }
    func restore() { run("restore") }
    func checkUpdate() { run("check-update") }
    func installUpdate() { run("update") }

    private func run(_ action:String) {
        guard !busy else {return}
        busy=true
        generation+=1
        let token=generation
        if action=="patch" {state="working";detail="";actionError=""}
        if action=="restore" {state="restoring";detail="";actionError=""}
        if action=="status" {actionError=""}
        if action=="update" {update="working";updateDetail=""}
        let guardURL = Bundle.main.resourceURL?.appendingPathComponent("guard")
        DispatchQueue.global(qos:.userInitiated).async { [weak self] in
            var report:Report?
            if let guardURL,
               let res = runBoundedProcess(executableURL: guardURL, arguments: ["antigravity-\(action)"], timeout: 30),
               !res.timedOut,
               let line = res.stdout.split(separator: 10).last,
               let decoded = try? JSONDecoder().decode(Report.self, from: Data(line)) {
                report = decoded
            }
            DispatchQueue.main.async {
                guard let self=self,self.generation==token else {return}
                self.busy=false
                guard let report else {
                    if action=="check-update" || action=="update" {self.update="error";self.updateDetail="Не удалось запустить патчер"}
                    else {self.state="error";self.detail="Не удалось запустить патчер"}
                    return
                }
                switch action {
                case "status","patch","restore":
                    self.state=report.state
                    self.version=report.version ?? ""
                    self.detail=report.detail ?? ""
                    self.targets=report.targets ?? []
                    if (action=="patch" || action=="restore") && (report.rc ?? 0) != 0 && (report.state=="patched" || report.state=="partial" || report.state=="unpatched") {
                        self.actionError=self.detail.isEmpty ? "Не удалось выполнить операцию" : self.detail
                    } else {
                        self.actionError=""
                    }
                case "check-update":
                    self.update=report.update ?? "error"
                    self.updateDetail=report.detail ?? ""
                case "update":
                    self.update=report.update ?? "error"
                    self.updateDetail=report.detail ?? ""
                    self.engineAt=report.engineAt ?? ""
                    if report.update=="installed" {self.run("status")}
                default:
                    break
                }
            }
        }
    }
}
final class AppUpdater:ObservableObject {
    struct Report:Decodable {
        let state:String
        let current:String?
        let latest:String?
        let tag:String?
        let releaseUrl:String?
        let detail:String?
        let rc:Int?
    }
    @Published private(set) var state="idle"
    @Published private(set) var latest=""
    @Published private(set) var detail=""
    @Published private(set) var releaseURL=""
    @Published private(set) var busy=false
    private var didInitialCheck=false

    var hasUpdate:Bool { state=="available" && !latest.isEmpty }
    var showBanner:Bool { (state=="available" || state=="downloading" || state=="installing") && !latest.isEmpty }
    var currentVersion:String {
        (Bundle.main.object(forInfoDictionaryKey:"CFBundleShortVersionString") as? String) ?? "0.0.0"
    }
    var summary:String {
        switch state {
        case "checking": return "Проверяем обновления…"
        case "downloading": return "Скачиваем обновление \(latest)…"
        case "available": return "Доступна версия \(latest)"
        case "current": return "Установлена последняя версия"
        case "installing": return detail.isEmpty ? "Установщик обновления открыт" : detail
        case "error": return detail.isEmpty ? "Не удалось проверить обновления" : detail
        default: return "Версия \(currentVersion)"
        }
    }

    func checkOnce() {
        guard !didInitialCheck else { return }
        didInitialCheck = true
        check()
    }
    func check() { run("check") }
    func install() { run("install") }

    private func run(_ action:String) {
        guard !busy else { return }
        busy = true
        state = action=="install" ? "downloading" : "checking"
        detail = ""
        let ver = currentVersion
        let guardURL = Bundle.main.resourceURL?.appendingPathComponent("guard")
        DispatchQueue.global(qos:.utility).async { [weak self] in
            var report:Report?
            if let guardURL,
               let res = runBoundedProcess(executableURL: guardURL, arguments: ["app-update-\(action)", ver], timeout: 30),
               !res.timedOut,
               let line = res.stdout.split(separator: 10).last,
               let decoded = try? JSONDecoder().decode(Report.self, from: Data(line)) {
                report = decoded
            }
            DispatchQueue.main.async {
                guard let self else { return }
                self.busy = false
                guard let report else {
                    self.state = "error"
                    self.detail = "Не удалось запустить проверку обновлений"
                    return
                }
                self.state = report.state
                if let l = report.latest, !l.isEmpty { self.latest = l }
                self.detail = report.detail ?? ""
                self.releaseURL = report.releaseUrl ?? ""
            }
        }
    }
}
final class MenuSpinner:NSProgressIndicator {
    override func hitTest(_ point:NSPoint)->NSView? {nil}
}
// SwiftUI disclosure and child view updates can change the ideal size without
// publishing anything on Monitor. Measure after AppKit finishes that layout pass.
final class PanelHost: NSHostingView<GuardPanel> {
    var sizeInvalidated: (() -> Void)?
    private var pendingMeasurement=false

    override func invalidateIntrinsicContentSize() {
        super.invalidateIntrinsicContentSize()
        scheduleMeasurement()
    }

    override func layout() {
        super.layout()
        scheduleMeasurement()
    }

    private func scheduleMeasurement() {
        guard !pendingMeasurement, window?.isVisible == true else { return }
        pendingMeasurement=true
        DispatchQueue.main.async { [weak self] in
            guard let self else { return }
            self.pendingMeasurement=false
            if self.window?.isVisible == true { self.sizeInvalidated?() }
        }
    }
}

final class TopAlignedClip: NSClipView {
    override var isFlipped: Bool { true }
}

final class StatusPanel: NSPanel {
    override var canBecomeKey: Bool { true }
    override func cancelOperation(_ sender: Any?) { orderOut(sender) }
}
final class GuardDelegate: NSObject, NSApplicationDelegate {
    let model = Monitor()
    private let mcpDNS = MCPDNSMonitor()
    private let systemDNS = SystemDNSMonitor()
    let path = NWPathMonitor()
    let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.variableLength)
    let panel = StatusPanel(contentRect:.zero, styleMask:[.borderless,.nonactivatingPanel], backing:.buffered, defer:false)
    let scroll = NSScrollView()
    lazy var host: PanelHost = {
        let view=PanelHost(rootView:GuardPanel(model:model))
        view.sizeInvalidated={ [weak self] in self?.position() }
        return view
    }()
    var signature: String?
    var periodic: Timer?
    var pending: DispatchWorkItem?
    var observation: AnyCancellable?
    var connectionObservation: AnyCancellable?
    private var mcpPause:AnyCancellable?
    private var proxyReadiness:AnyCancellable?
    private var monitoringActivity:NSObjectProtocol?
    private func maintainMonitoring(_ ready:Bool) {
        if ready && monitoringActivity == nil {
            monitoringActivity=ProcessInfo.processInfo.beginActivity(options:.userInitiatedAllowingIdleSystemSleep,
                reason:"Проверка активных маршрутов Guard")
        } else if !ready, let token=monitoringActivity {
            ProcessInfo.processInfo.endActivity(token)
            monitoringActivity=nil
        }
    }
    var outside: Any?
    var local: Any?
    var anchor = NSRect.zero
    var display: NSScreen?

    private let t3Queue = DispatchQueue(label: "guard.t3.migration", qos: .utility)
    private var antigravityWasOpen = false
    private var t3Retries = 0

    private func migrateT3(antigravityReady: Bool) {
        guard let helper = Bundle.main.url(forResource: "guard", withExtension: nil) else { return }
        let command = antigravityReady ? "t3-antigravity-ready" : "t3-migrate"
        t3Queue.async { [weak self] in
            let result = runBoundedProcess(executableURL: helper, arguments: [command], timeout: 5)
            if antigravityReady && result?.status != 0 {
                // A concurrent T3 settings save can invalidate the guarded write.
                DispatchQueue.main.async { [weak self] in
                    guard let self, self.t3Retries < 2 else { return }
                    self.t3Retries += 1
                    self.antigravityWasOpen = false
                }
            }
        }
    }

    func applicationDidFinishLaunching(_ n:Notification) {
        VectraTheme.registerBundledFonts()
        migrateT3(antigravityReady: false)
        mcpDNS.changed = { [weak self] hosts in self?.model.repairedMCPHosts = hosts }
        model.suspendMCPDNS = { [weak self] in self?.mcpDNS.suspend() }
        systemDNS.changed = { [weak self] state in self?.model.systemDNSState = state }
        model.setSystemDNSEnabled = { [weak self] enabled in
            guard let self else { return }
            UserDefaults.standard.set(enabled, forKey: "systemDNS")
            self.model.systemDNSEnabled = enabled
            if enabled && self.model.online {
                self.systemDNS.start()
            } else {
                self.systemDNS.stop()
            }
        }
        NSApp.setActivationPolicy(.accessory)
        model.proxy.routeChanged={ [weak self] in self?.recheck() }
        model.proxy.profileChanged={ [weak self] _ in
            guard let m=self?.model else{return}
            m.invalidate("",closeAll:false);m.check()
        }
        proxyReadiness=model.proxy.$ready.removeDuplicates().sink { [weak self] ready in self?.maintainMonitoring(ready) }
        mcpPause = model.proxy.$paused.removeDuplicates().sink { [weak self] paused in
            guard let self, self.signature != nil else { return }
            if paused { self.mcpDNS.stop() } else if self.model.online { self.mcpDNS.start() }
        }
        model.proxy.restore()
        panel.title = "AI Exit Guard"
        panel.isFloatingPanel = true
        panel.level = .popUpMenu
        panel.hidesOnDeactivate = false
        panel.collectionBehavior = [.transient,.moveToActiveSpace,.fullScreenAuxiliary]
        panel.hasShadow=true
        panel.isOpaque=false
        panel.backgroundColor = .clear
        panel.appearance = NSAppearance(named: .darkAqua)
        scroll.contentView=TopAlignedClip()
        scroll.wantsLayer=true
        scroll.layer?.cornerRadius=10
        scroll.layer?.masksToBounds=true
        scroll.layer?.borderWidth=1
        scroll.layer?.borderColor=NSColor(srgbRed: 72/255, green: 79/255, blue: 88/255, alpha: 1).cgColor
        scroll.backgroundColor = NSColor(srgbRed: 13/255, green: 17/255, blue: 23/255, alpha: 1)
        scroll.hasVerticalScroller=true
        scroll.autohidesScrollers=true
        scroll.scrollerStyle = .overlay
        scroll.documentView=host
        panel.contentView=scroll
        item.button?.target=self;item.button?.action=#selector(toggle)
        observation=model.objectWillChange.sink { [weak self] _ in
            DispatchQueue.main.async { if let self=self,self.panel.isVisible {self.position()} }
        }
        connectionObservation=model.connections.objectWillChange.sink { [weak self] _ in
            DispatchQueue.main.async { if let self, self.model.showConnections, self.panel.isVisible { self.position() } }
        }
        model.changed={ [weak self] in self?.draw() };draw()
        path.pathUpdateHandler={ [weak self] p in
            let links=p.availableInterfaces.filter{p.usesInterfaceType($0.type)}.map{"\($0.index):\($0.name)"}.sorted().joined(separator:",")
            let used:[NWInterface.InterfaceType]=[.wiredEthernet,.wifi,.cellular,.other,.loopback]
            let key="\(p.status)|\(links)|\(used.filter{p.usesInterfaceType($0)})|\(p.gateways.map{String(describing:$0)}.sorted())|\(p.supportsIPv4)|\(p.supportsIPv6)"
            DispatchQueue.main.async {
                guard let self=self,self.signature != key else{return}
                self.signature=key;self.model.online=p.status == .satisfied
                self.mcpDNS.stop()
                if self.model.online && !self.model.proxy.paused { self.mcpDNS.start() }
                self.systemDNS.stop()
                if self.model.online && self.model.systemDNSEnabled { self.systemDNS.start() }
                self.model.killSwitch.refresh()
                self.recheck(keepPinned:true)
            }
        }
        let timer=Timer(timeInterval:5,repeats:true){[weak self] _ in
            guard let self else { return }
            self.model.tick()
            // Wait for this relay's READY and service lease, not just a listening port.
            let open = self.model.online && self.model.proxy.ready && self.model.proxy.isOpen("Antigravity")
                && !UserDefaults.standard.bool(forKey: "disableT3AntigravityProxy")
            if !open {
                self.t3Retries = 0
                self.antigravityWasOpen = false
            } else if !self.antigravityWasOpen {
                let settings = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".t3/userdata/settings.json")
                guard FileManager.default.fileExists(atPath: settings.path) else { return }
                self.antigravityWasOpen = true
                self.migrateT3(antigravityReady: true)
            }
        }
        RunLoop.main.add(timer,forMode:.common)
        periodic=timer
        path.start(queue:DispatchQueue(label:"guard.network"))
        NSWorkspace.shared.notificationCenter.addObserver(self,selector:#selector(sleepDNS),name:NSWorkspace.willSleepNotification,object:nil)
        NSWorkspace.shared.notificationCenter.addObserver(self,selector:#selector(wake),name:NSWorkspace.didWakeNotification,object:nil)
        NotificationCenter.default.addObserver(self,selector:#selector(screenChanged),name:NSApplication.didChangeScreenParametersNotification,object:nil)
        outside=NSEvent.addGlobalMonitorForEvents(matching:[.leftMouseDown,.rightMouseDown]) { [weak self] _ in
            guard let self=self,self.panel.isVisible else{return}
            if NSApp.modalWindow != nil { return }
            let mouse=NSEvent.mouseLocation
            if !self.anchor.insetBy(dx:-3,dy:-4).contains(mouse) && !self.panel.frame.contains(mouse) {self.closePanel()}
        }
        local=NSEvent.addLocalMonitorForEvents(matching:[.leftMouseDown,.rightMouseDown,.keyDown]) { [weak self] event in
            guard let self=self,self.panel.isVisible else{return event}
            if NSApp.modalWindow != nil { return event }
            guard let win = event.window else { return event }
            if event.type == .keyDown {
                if event.keyCode==53 {
                    if win !== self.panel && (win.level.rawValue >= NSWindow.Level.popUpMenu.rawValue || self.panel.childWindows?.contains(where: { $0 === win }) == true) {
                        return event
                    }
                    self.closePanel();return nil
                }
            } else if win !== self.panel && win !== self.item.button?.window {
                if win.level.rawValue >= NSWindow.Level.popUpMenu.rawValue { return event }
                if self.panel.childWindows?.contains(where: { $0 === win }) == true { return event }
                self.closePanel()
            }
            return event
        }
        if !UserDefaults.standard.bool(forKey: "guardHasOpenedOnce") {
            UserDefaults.standard.set(true, forKey: "guardHasOpenedOnce")
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) { [weak self] in
                guard let self, !self.panel.isVisible else { return }
                self.toggle()
            }
        }
    }
    func recheck(keepPinned:Bool=false) {
        pending?.cancel()
        if model.proxy.proxyOnly {
            guard model.online, model.proxy.ready else { return }
            var clearedStale = false
            for host in model.monitoredHosts {
                if let row = model.rows[host], !row.IP.isEmpty {
                    let expected = model.proxy.expectedIP(Monitor.service(host))
                    if !expected.isEmpty && row.IP != expected {
                        model.fresh.remove(host)
                        model.rows.removeValue(forKey: host)
                        clearedStale = true
                    }
                }
            }
            if clearedStale { model.changed?() }
            let hadMissing = model.monitoredHosts.contains { model.finding($0).missingEvidence }
            if clearedStale || hadMissing || !model.fresh.isEmpty {
                let work=DispatchWorkItem{[weak self] in self?.model.check()}
                pending=work
                DispatchQueue.main.asyncAfter(deadline:.now()+0.7,execute:work)
            }
            return
        }
        // An interface update cannot authorize a new route. An already approved
        // static proxy retains only its original lease while we verify it again.
        let keepLease=keepPinned && model.online && model.proxy.ready && !model.proxy.expected.isEmpty
        model.invalidate("",closeAll:!keepLease)
        guard model.online else{return}
        let work=DispatchWorkItem{[weak self] in self?.model.check()}
        pending=work
        DispatchQueue.main.asyncAfter(deadline:.now()+0.7,execute:work)
    }
    @objc func sleepDNS(){ mcpDNS.stop(); systemDNS.stop() }
    @objc func wake(){
        mcpDNS.stop()
        if model.online && !model.proxy.paused { mcpDNS.start() }
        systemDNS.stop()
        if model.online && model.systemDNSEnabled { systemDNS.start() }
        recheck()
    }
    @objc func screenChanged(){
        guard panel.isVisible else{return}
        guard let id=display?.deviceDescription[NSDeviceDescriptionKey("NSScreenNumber")] as? NSNumber,
              let current=NSScreen.screens.first(where:{($0.deviceDescription[NSDeviceDescriptionKey("NSScreenNumber")] as? NSNumber)==id}) else {closePanel();return}
        display=current
        position()
    }
    @objc func closePanel(){model.showConnections=false;panel.orderOut(nil)}
    let spinner: NSProgressIndicator = {
        let indicator=MenuSpinner()
        indicator.style = .spinning
        indicator.controlSize = .small
        indicator.isDisplayedWhenStopped=false
        indicator.setAccessibilityLabel("Идёт проверка")
        return indicator
    }()
    private var drawnState:Recommendation?
    private var drawnProxyOnly=false
    private var drawnPaused=false
    private var displayedPage=""
    private var animating=false
    func draw(){
        let state=model.displayed(model.monitoredHosts)
        let title=model.proxy.paused ? "Прокси на паузе" : (model.proxy.proxyOnly && model.proxy.ready ? "Только прокси" : state.title)
        let label="AI Exit Guard · "+title+(model.running ? " · идёт проверка" : "")
        if let button=item.button {
            if spinner.superview == nil {
                button.addSubview(spinner)
                spinner.translatesAutoresizingMaskIntoConstraints=false
                NSLayoutConstraint.activate([spinner.trailingAnchor.constraint(equalTo:button.trailingAnchor,constant:-4),
                    spinner.centerYAnchor.constraint(equalTo:button.centerYAnchor),
                    spinner.widthAnchor.constraint(equalToConstant:14),spinner.heightAnchor.constraint(equalToConstant:14)])
            }
            let plain=model.proxy.proxyOnly && model.proxy.ready && model.online
            if drawnState != state || drawnProxyOnly != plain || drawnPaused != model.proxy.paused || animating != model.running {
                button.image=Recommendation.trayIcon(state:state,proxyOnly:plain,paused:model.proxy.paused,running:model.running)
                drawnPaused=model.proxy.paused
                drawnProxyOnly=plain
                drawnState=state
            }
            if animating != model.running {
                if model.running {spinner.startAnimation(nil)} else {spinner.stopAnimation(nil)}
                animating=model.running
            }
        }
        item.button?.setAccessibilityLabel(label)
        item.button?.toolTip=model.proxy.paused ? label : [label,model.explanation(for:model.monitoredHosts)].filter{!$0.isEmpty}.joined(separator:"\n")

    }
    func position(){
        guard let screen=display else{return}
        host.layoutSubtreeIfNeeded()
        let size=host.fittingSize
        guard size.width > 0, size.height > 0 else {return}
        let bounds=screen.visibleFrame.insetBy(dx:6,dy:6)
        let top=min(anchor.minY-4,bounds.maxY,screen.frame.maxY-NSStatusBar.system.thickness-4)
        let height=min(ceil(size.height),max(1,top-bounds.minY))
        let width=min(ceil(size.width),bounds.width)
        let x=min(max(bounds.minX,anchor.midX-width/2),bounds.maxX-width)
        let frame=NSRect(x:round(x),y:floor(top-height),width:width,height:height)
        if panel.frame != frame {panel.setFrame(frame,display:true)}
        let document=NSSize(width:width,height:ceil(size.height))
        if host.frame.size != document {host.setFrameSize(document)}
        // Keep the current scroll position during checks. Start a newly opened
        // page at its heading even when both pages exceed the screen height.
        let page: String
        if let storeScreen = model.store.screen {
            page = "store:" + storeScreen
        } else if model.showConnections {
            page = "connections"
        } else if model.proxySettings {
            page = "proxy"
        } else if model.permissions {
            page = "settings"
        } else {
            page = (model.selectedService ?? "home") + (model.showHistory ? "/history" : model.technical ? "/detail" : "")
        }
        let changedPage=page != displayedPage
        displayedPage=page
        if (changedPage || height >= document.height) && scroll.contentView.bounds.origin != .zero {
            scroll.contentView.scroll(to:.zero)
            scroll.reflectScrolledClipView(scroll.contentView)
        }
    }
    @objc func toggle(){
        if panel.isVisible {closePanel();return}
        guard let button=item.button,let window=button.window else{return}
        anchor=window.convertToScreen(button.convert(button.bounds,to:nil))
        let mouse=NSEvent.mouseLocation
        if NSApp.currentEvent?.type == .leftMouseUp,let screen=NSScreen.screens.first(where:{ $0.frame.contains(mouse) && mouse.y >= $0.frame.maxY-NSStatusBar.system.thickness-3 }){
            display=screen
            if !screen.frame.intersects(anchor) || abs(mouse.x-anchor.midX)>button.bounds.width {
                anchor=NSRect(x:mouse.x,y:screen.frame.maxY-NSStatusBar.system.thickness,width:1,height:1)
            }
        } else {display=window.screen ?? NSScreen.main}
        if let screen=display {
            model.connectionHeight=min(420,max(90,anchor.minY-screen.visibleFrame.minY-210))
        }
        model.selectedService=nil;model.technical=false;model.showHistory=false;model.permissions=false;model.proxySettings=false;model.showConnections=false;model.store.screen=nil
        model.panelOpenEpoch &+= 1
        model.readPermissions()
        model.killSwitch.refresh()
        position()
        if NSWorkspace.shared.accessibilityDisplayShouldReduceMotion {
            panel.alphaValue=1
            panel.makeKeyAndOrderFront(nil)
        } else {
            let targetFrame=panel.frame
            panel.alphaValue=0
            panel.setFrameOrigin(NSPoint(x:targetFrame.origin.x,y:targetFrame.origin.y+6))
            panel.makeKeyAndOrderFront(nil)
            NSAnimationContext.runAnimationGroup { ctx in
                ctx.duration=0.20
                ctx.timingFunction=CAMediaTimingFunction(controlPoints:0.22,1,0.36,1)
                panel.animator().alphaValue=1
                panel.animator().setFrameOrigin(targetFrame.origin)
            }
        }
    }
    func applicationShouldTerminate(_ sender:NSApplication)->NSApplication.TerminateReply {
        if model.proxy.busy {return .terminateCancel}
        if model.proxy.shouldReleaseDomainsOnQuit {
            model.proxy.releaseDomainsForQuit { ok in
                sender.reply(toApplicationShouldTerminate:ok && self.model.proxy.prepareForQuit())
            }
            return .terminateLater
        }
        return model.proxy.prepareForQuit() ? .terminateNow : .terminateCancel
    }
    func applicationWillTerminate(_ n:Notification){
        mcpDNS.stop()
        systemDNS.stop()
        maintainMonitoring(false)
        periodic?.invalidate();pending?.cancel();path.cancel();model.invalidate("");model.proxy.shutdown()
        if let outside=outside{NSEvent.removeMonitor(outside)}
        if let local=local{NSEvent.removeMonitor(local)}
    }
}
let app=NSApplication.shared
signal(SIGPIPE, SIG_IGN)
// An updater can check the new signature's Keychain access before stopping
// the working relay. Only the exit status leaves this process.
if CommandLine.arguments.dropFirst().elementsEqual(["--check-saved-proxy"]) {
    guard let data=ProxyVault.read(),
          (try? ProxyPlan.load(data)) != nil else {exit(1)}
    exit(0)
}
if CommandLine.arguments.dropFirst().elementsEqual(["--check-rule-helper"]) {
    let connection = NSXPCConnection(machServiceName: guardServiceName, options: .privileged)
    connection.remoteObjectInterface = NSXPCInterface(with: GuardRuleControl.self)
    connection.resume()
    let remote = connection.remoteObjectProxyWithErrorHandler { _ in exit(1) } as? GuardRuleControl
    remote?.ping { ok in exit(ok ? 0 : 1) }
    DispatchQueue.main.asyncAfter(deadline: .now() + 5) { exit(1) }
    RunLoop.main.run()
}
let delegate=GuardDelegate()
app.delegate=delegate
app.run()
