import AppKit
import SwiftUI

struct StoreProduct: Codable, Identifiable {
    let id: String
    let kind: String?
    let title: String
    let subtitle: String
    let description: String?
    let icon: String?
    let badge: String?
    let available: Bool
    let priceLabel: String?
    let pricesRub: [String: Int]?
    let countries: [String]?
    let amountsUsd: [Int]?
    let months: [Int]?
    let bundleLabel: String?

    var isPartnerSlot: Bool {
        kind == "partner_slot" || id.hasPrefix("partner:")
    }
}

struct StorePurchased: Codable, Identifiable {
    let id: String
    let kind: String
    let title: String
    let country: String?
    let expiresAt: String?
    let proxyLine: String?
    let cardNumber: String?
    let cardExp: String?
    let cardCvc: String?
    let billingAddress: String?
    let amountUsd: Int?
    let accountEmail: String?
    let accountPass: String?
    let bindService: String?
    let orderId: String?
    let renewable: Bool?
    let reloadable: Bool?

    var effectiveOrderId: String? {
        if let oid = orderId, !oid.isEmpty { return oid }
        if id.hasPrefix("ord_") { return id }
        return nil
    }

    var activeProtocol: String {
        guard let line = proxyLine?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() else {
            return "socks5"
        }
        return line.hasPrefix("http://") || line.hasPrefix("https://") ? "http" : "socks5"
    }
}

struct StoreCardOtp: Codable {
    let code: String
    let merchant: String
    let createdAt: String
}

struct StoreCardEvent: Codable, Identifiable {
    let id: String
    let kind: String
    let merchant: String
    let amountUsd: Double?
    let currency: String
    let status: String
    let createdAt: String
}

struct StoreCardStateReport: Decodable {
    let ok: Bool?
    let orderId: String?
    let reloadable: Bool?
    let balanceUsd: Double?
    let status: String?
    let lastFour: String?
    let latestOtp: StoreCardOtp?
    let events: [StoreCardEvent]?
    let detail: String?
    let rc: Int?
}

struct StoreVectraAuth: Codable {
    let token: String
    let vectraUserId: Int64
    let displayName: String
}

private struct ParsedProxyParts {
    let proto: String
    let username: String
    let password: String
    let hostPort: String
}

private func parseProxyLineParts(_ raw: String?) -> ParsedProxyParts? {
    guard let raw = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else { return nil }
    guard let schemeEnd = raw.range(of: "://") else { return nil }
    let proto = String(raw[..<schemeEnd.lowerBound]).uppercased()
    let rest = String(raw[schemeEnd.upperBound...])
    guard let atIdx = rest.lastIndex(of: "@") else { return nil }
    let creds = String(rest[..<atIdx])
    let hostPort = String(rest[rest.index(after: atIdx)...])
    guard let colonIdx = creds.firstIndex(of: ":") else { return nil }
    let user = String(creds[..<colonIdx])
    let pass = String(creds[creds.index(after: colonIdx)...])
    if user.isEmpty || hostPort.isEmpty { return nil }
    return ParsedProxyParts(proto: proto, username: user, password: pass, hostPort: hostPort)
}

private func parseExpiryDate(_ raw: String?) -> Date? {
    guard let raw = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !raw.isEmpty else { return nil }
    let iso = ISO8601DateFormatter()
    iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    if let d = iso.date(from: raw) { return d }
    let isoBasic = ISO8601DateFormatter()
    if let d = isoBasic.date(from: raw) { return d }
    let df = DateFormatter()
    df.locale = Locale(identifier: "en_US_POSIX")
    for fmt in ["dd.MM.yyyy", "yyyy-MM-dd"] {
        df.dateFormat = fmt
        if let d = df.date(from: raw) { return d }
    }
    return nil
}

private func maskedProxyLine(_ raw: String) -> String {
    guard let schemeEnd = raw.range(of: "://") else { return raw }
    let prefix = String(raw[..<schemeEnd.upperBound])
    let rest = String(raw[schemeEnd.upperBound...])
    guard let atIdx = rest.lastIndex(of: "@") else { return raw }
    let creds = String(rest[..<atIdx])
    let hostPort = String(rest[rest.index(after: atIdx)...])
    guard let colonIdx = creds.firstIndex(of: ":") else { return raw }
    let user = String(creds[..<colonIdx])
    return "\(prefix)\(user):••••••••@\(hostPort)"
}

private enum ExpiryState {
    case active
    case expiringSoon(days: Int)
    case graceExpired(daysLeft: Int)
    case fullyExpired

    var isExpired: Bool {
        switch self {
        case .graceExpired, .fullyExpired: return true
        default: return false
        }
    }

    var isFullyExpired: Bool {
        if case .fullyExpired = self { return true }
        return false
    }
}

private func classifyExpiry(_ raw: String?) -> ExpiryState {
    guard let d = parseExpiryDate(raw) else { return .active }
    let diff = d.timeIntervalSinceNow
    if diff < 0 {
        let overdue = abs(Int(floor(diff / 86400.0)))
        if overdue <= 3 {
            return .graceExpired(daysLeft: max(1, 3 - overdue))
        }
        return .fullyExpired
    }
    let days = Int(ceil(diff / 86400.0))
    if days <= 5 {
        return .expiringSoon(days: days)
    }
    return .active
}

private func expiryNoticeText(_ raw: String?) -> (text: String, isError: Bool)? {
    switch classifyExpiry(raw) {
    case .active:
        return nil
    case .expiringSoon(let days):
        return ("Истекает через \(days) дн. — можно продлить этот же IP", false)
    case .graceExpired(let left):
        return ("Срок истёк — этот IP ещё можно продлить (~\(left) дн.)", false)
    case .fullyExpired:
        return ("Срок действия прокси истёк", true)
    }
}

private func countryCountLabel(_ count: Int) -> String {
    let mod100 = count % 100
    let mod10 = count % 10
    let word: String
    if mod100 >= 11 && mod100 <= 14 {
        word = "стран"
    } else if mod10 == 1 {
        word = "страна"
    } else if mod10 >= 2 && mod10 <= 4 {
        word = "страны"
    } else {
        word = "стран"
    }
    return "\(count) \(word)"
}

private struct StoreCatalogReport: Decodable {
    let state: String
    let products: [StoreProduct]?
    let detail: String?
}

private struct StoreOrderReport: Decodable {
    let state: String
    let orderId: String?
    let paymentUrl: String?
    let item: StorePurchased?
    let detail: String?
    let rc: Int?
}

private struct StoreAuthStartReport: Decodable {
    let sessionId: String?
    let authUrl: String?
    let detail: String?
    let rc: Int?
}

private struct StoreAuthPollReport: Decodable {
    let state: String
    let token: String?
    let vectraUserId: Int64?
    let displayName: String?
    let detail: String?
    let rc: Int?
}

private struct StorePurchasesReport: Decodable {
    let vectraUserId: Int64?
    let displayName: String?
    let items: [StorePurchased]?
    let unauthorized: Bool?
    let detail: String?
    let rc: Int?
}

enum StoreVault {
    private static let vaultName = "store"
    private static let authVaultName = "store_auth"

    static func loadStrict() throws -> [StorePurchased]? {
        guard let data = try LocalVault.read(name: vaultName) else {
            return nil
        }
        return try JSONDecoder().decode([StorePurchased].self, from: data)
    }

    static func load() -> [StorePurchased] {
        (try? loadStrict()) ?? []
    }

    static func save(_ items: [StorePurchased]) {
        guard let data = try? JSONEncoder().encode(items) else { return }
        do {
            _ = try loadStrict()
        } catch {
            LocalVault.quarantineCorrupt(name: vaultName)
        }
        try? LocalVault.save(data, name: vaultName)
    }

    static func loadAuth() -> StoreVectraAuth? {
        guard let data = try? LocalVault.read(name: authVaultName),
              let decoded = try? JSONDecoder().decode(StoreVectraAuth.self, from: data),
              !decoded.token.isEmpty else {
            return nil
        }
        return decoded
    }

    static func saveAuth(_ auth: StoreVectraAuth?) {
        guard let auth else {
            LocalVault.clear(name: authVaultName)
            return
        }
        guard let data = try? JSONEncoder().encode(auth) else { return }
        try? LocalVault.save(data, name: authVaultName)
    }
}

final class StoreModel: ObservableObject {
    @Published var screen: String? = nil
    @Published var products: [StoreProduct] = [
        StoreProduct(id: "proxy", kind: nil, title: "Чистый прокси", subtitle: "Статический IP без скачков и банов",
                     description: nil, icon: nil, badge: nil,
                     available: false, priceLabel: nil, pricesRub: nil,
                     countries: ["Нидерланды", "Германия", "США", "Финляндия", "Великобритания", "Сингапур", "Япония"],
                     amountsUsd: nil, months: [1, 3], bundleLabel: nil),
        StoreProduct(id: "vectra_card", kind: nil, title: "Карта Vectra Pay", subtitle: "Для оплаты Claude, ChatGPT и Cursor",
                     description: nil, icon: nil, badge: nil,
                     available: false, priceLabel: nil, pricesRub: nil, countries: nil, amountsUsd: [20, 100, 200], months: nil, bundleLabel: nil),
        StoreProduct(id: "claude_account", kind: nil, title: "Аккаунт Claude", subtitle: "Верифицированный · можно сразу с IP",
                     description: nil, icon: nil, badge: nil,
                     available: false, priceLabel: nil, pricesRub: nil, countries: nil, amountsUsd: nil, months: nil, bundleLabel: "Добавить личный IP")
    ]

    var partnerProducts: [StoreProduct] {
        products.filter { $0.isPartnerSlot }
    }
    @Published var purchases: [StorePurchased] = []
    @Published var auth: StoreVectraAuth? = nil
    @Published var authBusy = false
    @Published var syncing = false
    @Published var switchingProtocol = false
    @Published var selectedCountry = "Нидерланды"
    @Published var countryQuery = ""
    @Published var selectedMonths = 1
    @Published var selectedProtocol = "socks5"
    @Published var selectedAmount = 20
    @Published var includePersonalIP = true
    @Published var busy = false
    @Published var statusMessage = ""
    @Published var copiedKey = ""
    @Published var revealedPasswordId = ""
    @Published var pendingOrderId = ""
    @Published var pendingPaymentUrl = ""
    @Published var pendingAuthUrl = ""
    @Published var pendingIsRenew = false
    @Published var pendingIsTopup = false
    @Published var cardStates: [String: StoreCardStateReport] = [:]
    @Published var redeemCode = ""
    @Published var redeeming = false
    var onOrderPaid: ((StorePurchased) -> Void)?
    var onPurchasesSynced: (([StorePurchased], Bool) -> Void)?
    private var pollTimer: Timer?
    private var pollInFlight = false
    private var authPollTimer: Timer?
    private var authPollInFlight = false
    private var cardPollTimer: Timer?
    private var cardPollInFlight = false
    private var pollingCardOrderId = ""
    private var authEpoch = UUID()
    private var storeVaultCorrupt = false
    private var openedDirectly = false
    private static let pendingOrderKey = "guardStorePendingOrderId"
    private static let pendingPaymentUrlKey = "guardStorePendingPaymentUrl"
    private static let pendingBindServiceKey = "guardStorePendingBindService"
    private static let pendingIsRenewKey = "guardStorePendingIsRenew"
    private static let pendingIsTopupKey = "guardStorePendingIsTopup"
    private static let rubFormatter: NumberFormatter = {
        let nf = NumberFormatter()
        nf.numberStyle = .decimal
        nf.groupingSeparator = " "
        nf.maximumFractionDigits = 0
        return nf
    }()

    init() {
        do {
            purchases = try StoreVault.loadStrict() ?? []
            storeVaultCorrupt = false
        } catch {
            purchases = []
            storeVaultCorrupt = true
        }
        auth = StoreVault.loadAuth()
        pendingOrderId = UserDefaults.standard.string(forKey: Self.pendingOrderKey) ?? ""
        pendingPaymentUrl = UserDefaults.standard.string(forKey: Self.pendingPaymentUrlKey) ?? ""
        pendingIsRenew = UserDefaults.standard.bool(forKey: Self.pendingIsRenewKey)
        pendingIsTopup = UserDefaults.standard.bool(forKey: Self.pendingIsTopupKey)
    }

    var isOpen: Bool { screen != nil }
    var isAwaitingPayment: Bool { !pendingOrderId.isEmpty }

    static func validatedWebURL(_ raw: String) -> URL? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: trimmed),
              let scheme = url.scheme?.lowercased(),
              let host = url.host?.lowercased(), !host.isEmpty else { return nil }
        if scheme == "https" { return url }
        if scheme == "http" && (host == "localhost" || host == "127.0.0.1") { return url }
        return nil
    }

    func openPendingPayment() {
        guard let url = Self.validatedWebURL(pendingPaymentUrl) else { return }
        NSWorkspace.shared.open(url)
    }

    func formatRub(_ amount: Int) -> String {
        let formatted = Self.rubFormatter.string(from: NSNumber(value: amount)) ?? "\(amount)"
        return "\(formatted) ₽"
    }

    func priceLabel(for productId: String, variantKey: String? = nil) -> String? {
        guard let prod = product(productId) else { return nil }
        if let key = variantKey, let amount = prod.pricesRub?[key], amount > 0 {
            return formatRub(amount)
        }
        if let label = prod.priceLabel, !label.isEmpty {
            return label
        }
        return nil
    }

    private func runGuardCLI(_ args: [String], stdin: Data? = nil, token: String? = nil) -> Data? {
        guard let executableURL = Bundle.main.resourceURL?.appendingPathComponent("guard") else { return nil }
        var env = ProcessInfo.processInfo.environment
        if let tok = token, !tok.isEmpty {
            env["GUARD_STORE_TOKEN"] = tok
        } else {
            env.removeValue(forKey: "GUARD_STORE_TOKEN")
        }
        guard let res = runBoundedProcess(
            executableURL: executableURL,
            arguments: args,
            environment: env,
            stdin: stdin,
            timeout: 30
        ), !res.timedOut else {
            return nil
        }
        guard let line = res.stdout.split(separator: 10).last else { return nil }
        return Data(line)
    }

    func open(_ target: String = "list", onPaid: ((StorePurchased) -> Void)? = nil) {
        if !isAwaitingPayment {
            statusMessage = ""
        }
        openedDirectly = (screen == nil && target != "list")
        screen = target
        refreshCatalog()
        if auth != nil {
            syncVectraPurchases(silent: true)
        }
        resumePendingOrderIfNeeded(onPaid: onPaid)
    }

    func resumePendingOrderIfNeeded(onPaid: ((StorePurchased) -> Void)? = nil) {
        let savedOrderId = UserDefaults.standard.string(forKey: Self.pendingOrderKey) ?? ""
        guard !savedOrderId.isEmpty else { return }
        if pendingOrderId != savedOrderId {
            pendingOrderId = savedOrderId
        }
        if pendingPaymentUrl.isEmpty,
           let savedUrl = UserDefaults.standard.string(forKey: Self.pendingPaymentUrlKey) {
            pendingPaymentUrl = savedUrl
        }
        if pollTimer == nil {
            statusMessage = "Проверяем незавершённую оплату…"
            startPolling(orderId: savedOrderId, onPaid: onPaid)
        }
    }

    func cancelPendingOrder() {
        clearPendingOrderState()
        statusMessage = ""
    }

    func goBack() {
        revealedPasswordId = ""
        stopCardPolling()
        if !isAwaitingPayment && !authBusy {
            statusMessage = ""
        }
        guard let current = screen else { return }
        if current == "list" {
            openedDirectly = false
            screen = nil
        } else if current.hasPrefix("item:") {
            screen = "purchases"
        } else if openedDirectly {
            openedDirectly = false
            screen = nil
        } else {
            screen = "list"
        }
    }

    func openPendingAuth() {
        guard let url = Self.validatedWebURL(pendingAuthUrl) else { return }
        NSWorkspace.shared.open(url)
    }

    func cancelVectraLogin() {
        authEpoch = UUID()
        authPollTimer?.invalidate()
        authPollTimer = nil
        authPollInFlight = false
        authBusy = false
        pendingAuthUrl = ""
        if !isAwaitingPayment {
            statusMessage = ""
        }
    }

    func product(_ id: String) -> StoreProduct? {
        products.first { $0.id == id }
    }

    func copyText(_ text: String, key: String) {
        let pb = NSPasteboard.general
        pb.clearContents()
        let item = NSPasteboardItem()
        item.setString(text, forType: .string)
        item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))
        item.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.TransientType"))
        pb.writeObjects([item])
        copiedKey = key
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.3) { [weak self] in
            if self?.copiedKey == key { self?.copiedKey = "" }
        }
    }

    private static func normalizedProxyEndpointKey(_ rawLine: String?) -> String? {
        guard let line = rawLine?.trimmingCharacters(in: .whitespacesAndNewlines), !line.isEmpty else {
            return nil
        }
        let scheme = ProxyClient.detectScheme(line, fallback: "socks5")
        guard let ep = try? ProxyEndpoint(line, scheme: scheme) else { return nil }
        return ep.endpointKey
    }

    private func upsertPurchase(_ item: StorePurchased) {
        if let idx = purchases.firstIndex(where: {
            $0.id == item.id ||
            (item.effectiveOrderId != nil && $0.effectiveOrderId == item.effectiveOrderId)
        }) {
            purchases[idx] = item
        } else {
            purchases.insert(item, at: 0)
        }
        StoreVault.save(purchases)
        storeVaultCorrupt = false
    }

    private func mergeCloudPurchases(_ remote: [StorePurchased]) {
        let localUnreadable: Bool
        do {
            _ = try StoreVault.loadStrict()
            localUnreadable = false
        } catch {
            localUnreadable = true
        }
        if (localUnreadable || storeVaultCorrupt) && remote.isEmpty && purchases.isEmpty {
            return
        }
        var merged = remote
        let remoteOrderIds = Set(remote.compactMap { $0.effectiveOrderId })
        let remoteIds = Set(remote.map { $0.id })
        let remoteEndpoints = Set(remote.compactMap { Self.normalizedProxyEndpointKey($0.proxyLine) })
        for local in purchases {
            if remoteIds.contains(local.id) { continue }
            if let oid = local.effectiveOrderId, remoteOrderIds.contains(oid) { continue }
            if let epKey = Self.normalizedProxyEndpointKey(local.proxyLine),
               remoteEndpoints.contains(epKey) {
                continue
            }
            merged.append(local)
        }
        purchases = merged
        StoreVault.save(merged)
        storeVaultCorrupt = false
    }

    func startVectraLogin() {
        guard !authBusy else { return }
        let epoch = UUID()
        authEpoch = epoch
        authBusy = true
        statusMessage = "Открываем вход через Vectra ID…"
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            let raw = self.runGuardCLI(["store-auth-start"], token: nil)
            let rep = raw.flatMap { try? JSONDecoder().decode(StoreAuthStartReport.self, from: $0) }
            DispatchQueue.main.async {
                guard self.authEpoch == epoch else { return }
                guard let rep, (rep.rc ?? 1) == 0,
                      let sid = rep.sessionId, let urlStr = rep.authUrl,
                      let url = Self.validatedWebURL(urlStr) else {
                    self.authBusy = false
                    self.pendingAuthUrl = ""
                    self.statusMessage = rep?.detail ?? "Не удалось открыть вход через Vectra ID."
                    return
                }
                self.pendingAuthUrl = url.absoluteString
                NSWorkspace.shared.open(url)
                self.statusMessage = "Подтвердите вход в браузере…"
                self.startAuthPolling(sessionId: sid, epoch: epoch)
            }
        }
    }

    private func startAuthPolling(sessionId: String, epoch: UUID) {
        authPollTimer?.invalidate()
        authPollInFlight = false
        var attempts = 0
        let timer = Timer(timeInterval: 2.5, repeats: true) { [weak self] timer in
            guard let self, self.authEpoch == epoch, self.authPollTimer === timer else {
                timer.invalidate()
                return
            }
            guard !self.authPollInFlight else { return }
            attempts += 1
            if attempts > 120 {
                timer.invalidate()
                self.authPollTimer = nil
                self.authPollInFlight = false
                self.authBusy = false
                self.pendingAuthUrl = ""
                self.statusMessage = "Время входа через Vectra ID истекло."
                return
            }
            self.authPollInFlight = true
            DispatchQueue.global(qos: .utility).async {
                let raw = self.runGuardCLI(["store-auth-poll", sessionId], token: nil)
                let rep = raw.flatMap { try? JSONDecoder().decode(StoreAuthPollReport.self, from: $0) }
                DispatchQueue.main.async {
                    guard self.authEpoch == epoch, self.authPollTimer === timer else { return }
                    self.authPollInFlight = false
                    guard self.authBusy else { return }
                    guard let rep else { return }
                    if rep.state == "authenticated",
                       let tok = rep.token, !tok.isEmpty,
                       let uid = rep.vectraUserId {
                        timer.invalidate()
                        self.authPollTimer = nil
                        self.authBusy = false
                        self.pendingAuthUrl = ""
                        let newAuth = StoreVectraAuth(
                            token: tok,
                            vectraUserId: uid,
                            displayName: rep.displayName ?? "Vectra #\(uid)"
                        )
                        self.auth = newAuth
                        StoreVault.saveAuth(newAuth)
                        self.statusMessage = "Вход выполнен: \(newAuth.displayName). Синхронизируем покупки…"
                        self.syncVectraPurchases(silent: false)
                    } else if rep.state == "expired" || (rep.state == "error" && (rep.rc ?? 1) == 0) {
                        timer.invalidate()
                        self.authPollTimer = nil
                        self.authBusy = false
                        self.pendingAuthUrl = ""
                        self.statusMessage = rep.detail ?? "Вход не завершён."
                    }
                }
            }
        }
        RunLoop.main.add(timer, forMode: .common)
        authPollTimer = timer
    }

    func syncVectraPurchases(silent: Bool = false) {
        guard let currentAuth = auth, !syncing else { return }
        syncing = true
        if !silent {
            statusMessage = "Синхронизируем покупки с Vectra ID…"
        }
        let localOrderIds = purchases.compactMap { $0.effectiveOrderId }
        DispatchQueue.global(qos: .utility).async { [weak self] in
            guard let self else { return }
            if !localOrderIds.isEmpty,
               let claimData = try? JSONSerialization.data(withJSONObject: ["orderIds": localOrderIds]) {
                _ = self.runGuardCLI(["store-claim", "-"], stdin: claimData, token: currentAuth.token)
            }
            let raw = self.runGuardCLI(["store-purchases"], token: currentAuth.token)
            let rep = raw.flatMap { try? JSONDecoder().decode(StorePurchasesReport.self, from: $0) }
            DispatchQueue.main.async {
                self.syncing = false
                guard let rep else {
                    if !silent { self.statusMessage = "Не удалось загрузить покупки." }
                    return
                }
                if rep.unauthorized == true {
                    self.auth = nil
                    StoreVault.saveAuth(nil)
                    if !silent { self.statusMessage = "Сессия Vectra ID истекла — войдите снова." }
                    return
                }
                if (rep.rc ?? 1) == 0 {
                    let remoteItems = rep.items ?? []
                    self.mergeCloudPurchases(remoteItems)
                    self.onPurchasesSynced?(self.purchases, !silent)
                    if !silent {
                        self.statusMessage = remoteItems.isEmpty
                            ? "Синхронизировано с Vectra ID."
                            : "Восстановлено покупок: \(remoteItems.count)."
                    }
                } else if !silent {
                    self.statusMessage = rep.detail ?? "Ошибка синхронизации."
                }
            }
        }
    }

    func logoutVectra() {
        let tok = auth?.token
        auth = nil
        StoreVault.saveAuth(nil)
        statusMessage = "Вы вышли из Vectra ID. Локальные покупки сохранены."
        if let tok, !tok.isEmpty {
            DispatchQueue.global(qos: .utility).async { [weak self] in
                _ = self?.runGuardCLI(["store-logout"], token: tok)
            }
        }
    }

    func switchProtocol(for item: StorePurchased, to targetProtocol: String, onUpdated: @escaping (StorePurchased) -> Void) {
        guard !switchingProtocol, let oid = item.effectiveOrderId else { return }
        switchingProtocol = true
        statusMessage = "Переключаем протокол на \(targetProtocol.uppercased())…"
        let payload: [String: String] = ["orderId": oid, "protocol": targetProtocol]
        guard let jsonData = try? JSONSerialization.data(withJSONObject: payload) else {
            switchingProtocol = false
            return
        }
        let token = self.auth?.token
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            let raw = self.runGuardCLI(["store-switch-protocol", "-"], stdin: jsonData, token: token)
            let rep = raw.flatMap { try? JSONDecoder().decode(StoreOrderReport.self, from: $0) }
            DispatchQueue.main.async {
                self.switchingProtocol = false
                if let rep, (rep.rc ?? 1) == 0, let updated = rep.item {
                    self.upsertPurchase(updated)
                    self.screen = "item:" + updated.id
                    self.statusMessage = "Протокол переключён на \(updated.activeProtocol.uppercased())."
                    onUpdated(updated)
                } else {
                    self.statusMessage = rep?.detail ?? "Не удалось переключить протокол (лимит 1 раз в месяц)."
                }
            }
        }
    }

    func refreshCatalog() {
        let token = self.auth?.token
        DispatchQueue.global(qos: .utility).async { [weak self] in
            guard let self else { return }
            guard let line = self.runGuardCLI(["store-catalog"], token: token),
                  let report = try? JSONDecoder().decode(StoreCatalogReport.self, from: line),
                  let items = report.products, !items.isEmpty else { return }
            DispatchQueue.main.async {
                self.products = items
                if let list = items.first(where: { $0.id == "proxy" })?.countries,
                   !list.isEmpty, !list.contains(self.selectedCountry) {
                    self.selectedCountry = list[0]
                }
            }
        }
    }

    func createOrder(_ payload: [String: Any], onPaid: ((StorePurchased) -> Void)? = nil) {
        guard !busy,
              let jsonData = try? JSONSerialization.data(withJSONObject: payload) else { return }
        let requestedBind = payload["bindService"] as? String
        let pid = payload["productId"] as? String
        let isRenew = pid == "proxy_renew"
        let isTopup = pid == "vectra_card_topup"
        let token = self.auth?.token
        busy = true
        statusMessage = "Создаём заказ…"
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            let raw = self.runGuardCLI(["store-order", "-"], stdin: jsonData, token: token)
            let report = raw.flatMap { try? JSONDecoder().decode(StoreOrderReport.self, from: $0) }
            DispatchQueue.main.async {
                self.busy = false
                guard let report, (report.rc ?? 1) == 0, let orderId = report.orderId,
                      let urlStr = report.paymentUrl, let url = Self.validatedWebURL(urlStr) else {
                    self.statusMessage = report?.detail ?? "Сервис оплаты скоро заработает."
                    return
                }
                self.pendingOrderId = orderId
                self.pendingPaymentUrl = url.absoluteString
                self.pendingIsRenew = isRenew
                self.pendingIsTopup = isTopup
                UserDefaults.standard.set(orderId, forKey: Self.pendingOrderKey)
                UserDefaults.standard.set(url.absoluteString, forKey: Self.pendingPaymentUrlKey)
                if isRenew {
                    UserDefaults.standard.set(true, forKey: Self.pendingIsRenewKey)
                } else {
                    UserDefaults.standard.removeObject(forKey: Self.pendingIsRenewKey)
                }
                if isTopup {
                    UserDefaults.standard.set(true, forKey: Self.pendingIsTopupKey)
                } else {
                    UserDefaults.standard.removeObject(forKey: Self.pendingIsTopupKey)
                }
                if let requestedBind, !requestedBind.isEmpty {
                    UserDefaults.standard.set(requestedBind, forKey: Self.pendingBindServiceKey)
                } else {
                    UserDefaults.standard.removeObject(forKey: Self.pendingBindServiceKey)
                }
                NSWorkspace.shared.open(url)
                self.statusMessage = "Ждём подтверждения оплаты…"
                self.startPolling(orderId: orderId, onPaid: onPaid)
            }
        }
    }

    private func resolvePendingBindService(_ item: StorePurchased) -> StorePurchased {
        let savedBind = UserDefaults.standard.string(forKey: Self.pendingBindServiceKey)
        guard (item.bindService == nil || item.bindService?.isEmpty == true),
              let savedBind, !savedBind.isEmpty else {
            return item
        }
        return StorePurchased(
            id: item.id, kind: item.kind, title: item.title, country: item.country,
            expiresAt: item.expiresAt, proxyLine: item.proxyLine, cardNumber: item.cardNumber,
            cardExp: item.cardExp, cardCvc: item.cardCvc, billingAddress: item.billingAddress,
            amountUsd: item.amountUsd, accountEmail: item.accountEmail, accountPass: item.accountPass,
            bindService: savedBind, orderId: item.orderId, renewable: item.renewable, reloadable: item.reloadable
        )
    }

    private func clearPendingOrderState() {
        pollTimer?.invalidate()
        pollTimer = nil
        pollInFlight = false
        pendingOrderId = ""
        pendingPaymentUrl = ""
        pendingIsRenew = false
        pendingIsTopup = false
        UserDefaults.standard.removeObject(forKey: Self.pendingOrderKey)
        UserDefaults.standard.removeObject(forKey: Self.pendingPaymentUrlKey)
        UserDefaults.standard.removeObject(forKey: Self.pendingBindServiceKey)
        UserDefaults.standard.removeObject(forKey: Self.pendingIsRenewKey)
        UserDefaults.standard.removeObject(forKey: Self.pendingIsTopupKey)
    }

    private func startPolling(orderId: String, onPaid: ((StorePurchased) -> Void)? = nil) {
        pollTimer?.invalidate()
        pollInFlight = false
        var attempts = 0
        let timer = Timer(timeInterval: 3, repeats: true) { [weak self] timer in
            guard let self, self.pollTimer === timer else { timer.invalidate(); return }
            guard !self.pollInFlight else { return }
            attempts += 1
            if attempts > 120 {
                self.clearPendingOrderState()
                self.statusMessage = "Время ожидания оплаты истекло."
                return
            }
            let token = self.auth?.token
            self.pollInFlight = true
            DispatchQueue.global(qos: .utility).async {
                let raw = self.runGuardCLI(["store-poll", orderId], token: token)
                let rep = raw.flatMap { try? JSONDecoder().decode(StoreOrderReport.self, from: $0) }
                DispatchQueue.main.async {
                    guard self.pollTimer === timer else { return }
                    self.pollInFlight = false
                    guard self.pendingOrderId == orderId else { return }
                    guard let rep else { return }
                    if rep.state == "paid", let rawItem = rep.item {
                        let wasRenew = self.pendingIsRenew || UserDefaults.standard.bool(forKey: Self.pendingIsRenewKey)
                        let wasTopup = self.pendingIsTopup || UserDefaults.standard.bool(forKey: Self.pendingIsTopupKey)
                        let item = self.resolvePendingBindService(rawItem)
                        self.clearPendingOrderState()
                        self.upsertPurchase(item)
                        if wasTopup {
                            self.statusMessage = "Карта пополнена."
                            self.screen = "item:" + item.id
                            if let oid = item.effectiveOrderId {
                                self.refreshCardState(orderId: oid)
                            }
                        } else if wasRenew {
                            self.statusMessage = "Прокси продлён."
                            self.screen = "item:" + item.id
                            self.onOrderPaid?(item)
                            onPaid?(item)
                        } else {
                            self.statusMessage = "Готово! Сохранено в «Мои покупки»."
                            if item.kind == "proxy" {
                                self.openedDirectly = false
                                self.screen = nil
                            } else {
                                self.screen = "item:" + item.id
                            }
                            self.onOrderPaid?(item)
                            onPaid?(item)
                        }
                    } else if rep.state == "expired" || (rep.state == "error" && (rep.rc ?? 1) == 0) {
                        self.clearPendingOrderState()
                        self.statusMessage = rep.detail ?? "Заказ не оплачен."
                    } else if rep.state != "error", let detail = rep.detail, !detail.isEmpty {
                        self.statusMessage = detail
                    }
                }
            }
        }
        RunLoop.main.add(timer, forMode: .common)
        pollTimer = timer
    }

    func refreshCardState(orderId: String) {
        guard !cardPollInFlight else { return }
        let token = self.auth?.token
        cardPollInFlight = true
        DispatchQueue.global(qos: .utility).async { [weak self] in
            guard let self else { return }
            let raw = self.runGuardCLI(["store-card-state", orderId], token: token)
            let rep = raw.flatMap { try? JSONDecoder().decode(StoreCardStateReport.self, from: $0) }
            DispatchQueue.main.async {
                self.cardPollInFlight = false
                if let rep, (rep.rc ?? 1) == 0 {
                    self.cardStates[orderId] = rep
                }
            }
        }
    }

    func startCardPollingIfNeeded(for item: StorePurchased) {
        guard item.kind == "vectra_card", let oid = item.effectiveOrderId else {
            stopCardPolling()
            return
        }
        if pollingCardOrderId == oid && cardPollTimer != nil {
            refreshCardState(orderId: oid)
            return
        }
        stopCardPolling()
        pollingCardOrderId = oid
        refreshCardState(orderId: oid)
        let timer = Timer(timeInterval: 4.0, repeats: true) { [weak self] _ in
            guard let self, self.pollingCardOrderId == oid else { return }
            self.refreshCardState(orderId: oid)
        }
        RunLoop.main.add(timer, forMode: .common)
        cardPollTimer = timer
    }

    func stopCardPolling() {
        cardPollTimer?.invalidate()
        cardPollTimer = nil
        cardPollInFlight = false
        pollingCardOrderId = ""
    }

    func redeemDigisellerCode() {
        let trimmed = redeemCode.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !redeeming, !trimmed.isEmpty else { return }
        let token = self.auth?.token
        redeeming = true
        statusMessage = "Проверяем код покупки Plati / Digiseller…"
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            guard let self else { return }
            let raw = self.runGuardCLI(["store-redeem", trimmed], token: token)
            let rep = raw.flatMap { try? JSONDecoder().decode(StoreOrderReport.self, from: $0) }
            DispatchQueue.main.async {
                self.redeeming = false
                if let rep, (rep.rc ?? 1) == 0, let item = rep.item {
                    self.redeemCode = ""
                    self.upsertPurchase(item)
                    self.statusMessage = "Прокси по коду активирован!"
                    self.screen = "item:" + item.id
                    self.onOrderPaid?(item)
                } else {
                    self.statusMessage = rep?.detail ?? "Не удалось проверить код покупки."
                }
            }
        }
    }
}

struct StoreView: View {
    @ObservedObject var store: StoreModel
    @ObservedObject var proxy: ProxyClient
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        let screenKey = store.screen ?? "list"
        VStack(alignment: .leading, spacing: 12) {
            if store.screen == "list" {
                vectraAccountCard()
                    .vectraAppear(index: 0, trigger: screenKey)

                VectraCard(padding: 8) {
                    VectraSectionLabel("Каталог Vectra")
                        .padding(.horizontal, 6)
                        .padding(.top, 4)
                        .padding(.bottom, 6)
                    VStack(spacing: 4) {
                        storeRow(icon: "globe", tint: VectraTheme.cyanLight, bgTint: VectraTheme.cyan, title: "Чистый прокси",
                                 subtitle: "Статический IP · SOCKS5 и HTTP",
                                 trailing: store.product("proxy")?.priceLabel ?? "") { store.screen = "proxy" }
                        VectraDivider(verticalPadding: 1)
                        storeRow(icon: "creditcard.fill", tint: VectraTheme.cyanLight, bgTint: VectraTheme.cyanDark, title: "Карта Vectra Pay",
                                 subtitle: "Пополняемая 3DS-карта · коды прямо в Guard",
                                 trailing: store.product("vectra_card")?.priceLabel ?? "") { store.screen = "card" }
                        VectraDivider(verticalPadding: 1)
                        storeRow(icon: "sparkles", tint: VectraTheme.warningLight, bgTint: VectraTheme.warning, title: "Аккаунт Claude",
                                 subtitle: "Пройден паспортный KYC · родная почта",
                                 trailing: store.product("claude_account")?.priceLabel ?? "") { store.screen = "claude" }
                    }
                }
                .vectraAppear(index: 1, trigger: screenKey)

                if !store.partnerProducts.isEmpty {
                    VectraCard(padding: 8) {
                        VectraSectionLabel("Партнёрские сервисы")
                            .padding(.horizontal, 6)
                            .padding(.top, 4)
                            .padding(.bottom, 6)
                        VStack(spacing: 4) {
                            ForEach(Array(store.partnerProducts.enumerated()), id: \.element.id) { idx, prod in
                                if idx > 0 { VectraDivider(verticalPadding: 1) }
                                storeRow(
                                    icon: partnerSymbol(prod.icon),
                                    tint: VectraTheme.tealLight,
                                    bgTint: VectraTheme.teal,
                                    title: prod.title,
                                    subtitle: prod.subtitle,
                                    trailing: prod.priceLabel ?? (prod.available ? "" : "Скоро")
                                ) {
                                    store.screen = prod.id
                                }
                            }
                        }
                    }
                    .vectraAppear(index: 2, trigger: screenKey)
                }

                VectraCard(padding: 8) {
                    storeRow(icon: "checkmark.seal.fill", tint: VectraTheme.tealLight, bgTint: VectraTheme.teal, title: "Мои покупки",
                             subtitle: store.auth != nil ? "Синхронизированы с Vectra ID" : "Карты, аккаунты и прокси",
                             trailing: store.purchases.isEmpty ? "" : "\(store.purchases.count)") {
                        store.screen = "purchases"
                    }
                }
                .vectraAppear(index: store.partnerProducts.isEmpty ? 2 : 3, trigger: screenKey)
            } else if store.screen == "proxy" {
                let prod = store.product("proxy")
                let allCountries = prod?.countries ?? ["Нидерланды", "Германия", "США", "Финляндия", "Великобритания", "Сингапур", "Япония"]
                let query = store.countryQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                let filtered = query.isEmpty ? allCountries : allCountries.filter { $0.lowercased().contains(query) }
                VectraCard(tone: VectraTheme.cyan, featured: true, padding: 12) {
                    HStack(spacing: 10) {
                        VectraIconWell(symbol: "globe", tint: VectraTheme.cyanLight, backgroundTint: VectraTheme.cyan, size: 34)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Чистый прокси")
                                .font(VectraTheme.ui(15, weight: .bold))
                                .foregroundStyle(VectraTheme.textStrong)
                            Text("Выделенный IP, проверенный для Claude, ChatGPT и Antigravity.")
                                .font(VectraTheme.ui(11.5, weight: .regular))
                                .foregroundStyle(VectraTheme.textMuted)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
                .vectraAppear(index: 0, trigger: screenKey)
                VectraCard(padding: 12) {
                    VStack(alignment: .leading, spacing: 10) {
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                VectraSectionLabel("Страна")
                                Spacer()
                                if allCountries.count > 7 {
                                    Text(query.isEmpty ? countryCountLabel(allCountries.count) : countryCountLabel(filtered.count))
                                        .font(VectraTheme.ui(10.5, weight: .medium))
                                        .foregroundStyle(VectraTheme.textMuted)
                                }
                            }
                            if allCountries.count > 10 {
                                TextField("Поиск страны…", text: $store.countryQuery)
                                    .vectraField(mono: false)
                                    .onChange(of: store.countryQuery) { newVal in
                                        let q = newVal.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                                        if !q.isEmpty, let first = allCountries.first(where: { $0.lowercased().contains(q) }) {
                                            store.selectedCountry = first
                                        }
                                    }
                            }
                            if filtered.isEmpty {
                                HStack(spacing: 6) {
                                    Image(systemName: "magnifyingglass")
                                        .font(.system(size: 11.5, weight: .medium))
                                        .foregroundStyle(VectraTheme.textMuted)
                                    Text("Ничего не найдено")
                                        .font(VectraTheme.ui(12, weight: .medium))
                                        .foregroundStyle(VectraTheme.textMuted)
                                    Spacer()
                                }
                                .padding(.horizontal, 10)
                                .frame(maxWidth: .infinity, minHeight: 34)
                                .background(VectraTheme.bgDeep, in: RoundedRectangle(cornerRadius: VectraTheme.radiusMd, style: .continuous))
                                .overlay(RoundedRectangle(cornerRadius: VectraTheme.radiusMd, style: .continuous).strokeBorder(VectraTheme.borderMuted, lineWidth: 1))
                            } else {
                                let displayCountry = filtered.contains(store.selectedCountry) ? store.selectedCountry : (filtered.first ?? store.selectedCountry)
                                Menu {
                                    ForEach(filtered, id: \.self) { country in
                                        Button {
                                            store.selectedCountry = country
                                        } label: {
                                            if country == store.selectedCountry {
                                                Label(country, systemImage: "checkmark")
                                            } else {
                                                Text(country)
                                            }
                                        }
                                    }
                                } label: {
                                    HStack(spacing: 8) {
                                        Text(displayCountry)
                                            .font(VectraTheme.ui(12.5, weight: .semibold))
                                            .foregroundStyle(VectraTheme.textStrong)
                                            .lineLimit(1)
                                        Spacer(minLength: 4)
                                        Image(systemName: "chevron.up.chevron.down")
                                            .font(.system(size: 10.5, weight: .semibold))
                                            .foregroundStyle(VectraTheme.cyanLight)
                                    }
                                    .padding(.horizontal, 10)
                                    .frame(maxWidth: .infinity, minHeight: 34)
                                    .background(VectraTheme.bgDeep, in: RoundedRectangle(cornerRadius: VectraTheme.radiusMd, style: .continuous))
                                    .overlay(RoundedRectangle(cornerRadius: VectraTheme.radiusMd, style: .continuous).strokeBorder(VectraTheme.border, lineWidth: 1))
                                    .contentShape(Rectangle())
                                }
                                .menuStyle(.button)
                                .buttonStyle(.plain)
                                .menuIndicator(.hidden)
                                .accessibilityLabel("Выбор страны: \(displayCountry)")
                            }
                        }
                        VStack(alignment: .leading, spacing: 6) {
                            VectraSectionLabel("Срок")
                            let showSixMonths = prod?.months?.contains(6) == true || prod?.pricesRub?["6"] != nil
                            let monthOptions: [(String, Int)] = showSixMonths
                                ? [("1 месяц", 1), ("3 месяца", 3), ("6 месяцев", 6)]
                                : [("1 месяц", 1), ("3 месяца", 3)]
                            VectraSegmentedControl(
                                options: monthOptions,
                                selection: $store.selectedMonths
                            )
                        }
                        VStack(alignment: .leading, spacing: 6) {
                            VectraSectionLabel("Протокол")
                            VectraSegmentedControl(
                                options: [("SOCKS5", "socks5"), ("HTTP", "http")],
                                selection: $store.selectedProtocol
                            )
                        }
                    }
                }
                .vectraAppear(index: 1, trigger: screenKey)
                let priceHint = store.priceLabel(for: "proxy", variantKey: "\(store.selectedMonths)").map { " · \($0)" } ?? ""
                orderButton(available: prod?.available == true,
                            disabled: filtered.isEmpty,
                            title: prod?.available == true ? "Оплатить\(priceHint)" : "Оплатить · Скоро") {
                    store.createOrder([
                        "productId": "proxy",
                        "country": store.selectedCountry,
                        "months": store.selectedMonths,
                        "protocol": store.selectedProtocol
                    ])
                }
                .vectraAppear(index: 2, trigger: screenKey)
                Text("После оплаты прокси сам добавится в Guard и подключится.")
                    .font(VectraTheme.ui(11, weight: .regular))
                    .foregroundStyle(VectraTheme.textMuted)
                    .fixedSize(horizontal: false, vertical: true)
            } else if store.screen == "card" {
                let prod = store.product("vectra_card")
                let amounts = prod?.amountsUsd ?? [5, 20, 50, 100, 200]
                VectraCard(tone: VectraTheme.cyan, featured: true, padding: 12) {
                    HStack(spacing: 10) {
                        VectraIconWell(symbol: "creditcard.fill", tint: VectraTheme.cyanLight, backgroundTint: VectraTheme.cyan, size: 34)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Карта Vectra Pay")
                                .font(VectraTheme.ui(15, weight: .bold))
                                .foregroundStyle(VectraTheme.textStrong)
                            Text("Открывается один раз — дальше пополняете в 1 клик и получаете коды 3DS прямо здесь.")
                                .font(VectraTheme.ui(11.5, weight: .regular))
                                .foregroundStyle(VectraTheme.textMuted)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
                .vectraAppear(index: 0, trigger: screenKey)
                .onAppear {
                    if !amounts.contains(store.selectedAmount), let first = amounts.first {
                        store.selectedAmount = first
                    }
                }
                VectraCard(padding: 12) {
                    VStack(alignment: .leading, spacing: 6) {
                        VectraSectionLabel("Стартовый баланс")
                        VectraSegmentedControl(
                            options: amounts.map { ("$\($0)", $0) },
                            selection: $store.selectedAmount
                        )
                    }
                }
                .vectraAppear(index: 1, trigger: screenKey)
                let priceHint = store.priceLabel(for: "vectra_card", variantKey: "\(store.selectedAmount)").map { " · \($0)" } ?? ""
                orderButton(available: prod?.available == true,
                            title: prod?.available == true ? "Выпустить карту\(priceHint)" : "Выпустить карту · Скоро") {
                    store.createOrder(["productId": "vectra_card", "amountUsd": store.selectedAmount])
                }
                .vectraAppear(index: 2, trigger: screenKey)
                Text("После оплаты карта, баланс и коды 3DS появятся в «Мои покупки».")
                    .font(VectraTheme.ui(11, weight: .regular))
                    .foregroundStyle(VectraTheme.textMuted)
                    .fixedSize(horizontal: false, vertical: true)
            } else if store.screen == "claude" {
                let prod = store.product("claude_account")
                let canBundleIp = (prod?.bundleLabel != nil)
                let useIp = canBundleIp && store.includePersonalIP
                VectraCard(tone: VectraTheme.warning, padding: 12) {
                    HStack(spacing: 10) {
                        VectraIconWell(symbol: "sparkles", tint: VectraTheme.warningLight, backgroundTint: VectraTheme.warning, size: 34)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Аккаунт Claude")
                                .font(VectraTheme.ui(15, weight: .bold))
                                .foregroundStyle(VectraTheme.textStrong)
                            Text("Пройден паспортный KYC (Persona) · доступ к родной почте.")
                                .font(VectraTheme.ui(11.5, weight: .regular))
                                .foregroundStyle(VectraTheme.textMuted)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
                .vectraAppear(index: 0, trigger: screenKey)
                if canBundleIp {
                    VectraCard(padding: 12) {
                        HStack(spacing: 10) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("Добавить личный IP")
                                    .font(VectraTheme.ui(12.5, weight: .semibold))
                                    .foregroundStyle(VectraTheme.textStrong)
                                Text("Привяжется к Claude автоматически")
                                    .font(VectraTheme.ui(11, weight: .regular))
                                    .foregroundStyle(VectraTheme.textMuted)
                            }
                            Spacer()
                            Toggle("Добавить личный IP", isOn: $store.includePersonalIP)
                                .labelsHidden().toggleStyle(VectraToggleStyle())
                        }
                    }
                    .vectraAppear(index: 1, trigger: screenKey)
                }
                let claudeKey = useIp ? "withProxy" : "base"
                let priceHint = store.priceLabel(for: "claude_account", variantKey: claudeKey).map { " · \($0)" } ?? ""
                orderButton(available: prod?.available == true,
                            title: prod?.available == true ? "Оплатить\(priceHint)" : "Оплатить · Скоро") {
                    store.createOrder(["productId": "claude_account", "withProxy": useIp])
                }
                .vectraAppear(index: 2, trigger: screenKey)
                Text("Логин, пароль и почта сохранятся в «Мои покупки» (или на почте заказа при оплате через Plati).")
                    .font(VectraTheme.ui(11, weight: .regular))
                    .foregroundStyle(VectraTheme.textMuted)
                    .fixedSize(horizontal: false, vertical: true)
            } else if let current = store.screen, current.hasPrefix("partner:"),
                      let prod = store.product(current) {
                let priceHint = store.priceLabel(for: prod.id, variantKey: "base").map { " · \($0)" } ?? ""
                VectraCard(tone: VectraTheme.teal, padding: 12) {
                    HStack(spacing: 10) {
                        VectraIconWell(symbol: partnerSymbol(prod.icon), tint: VectraTheme.tealLight, backgroundTint: VectraTheme.teal, size: 34)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(prod.title)
                                .font(VectraTheme.ui(15, weight: .bold))
                                .foregroundStyle(VectraTheme.textStrong)
                            Text((prod.description?.isEmpty == false ? prod.description! : prod.subtitle))
                                .font(VectraTheme.ui(11.5, weight: .regular))
                                .foregroundStyle(VectraTheme.textMuted)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
                .vectraAppear(index: 0, trigger: screenKey)
                orderButton(available: prod.available,
                            title: prod.available ? "Перейти к оплате\(priceHint)" : "Временно недоступно") {
                    store.createOrder(["productId": prod.id])
                }
                .vectraAppear(index: 1, trigger: screenKey)
                Text("Оплата проходит через партнёра Digiseller (СБП). Данные и инструкция придут на почту заказа.")
                    .font(VectraTheme.ui(11, weight: .regular))
                    .foregroundStyle(VectraTheme.textMuted)
                    .fixedSize(horizontal: false, vertical: true)
            } else if store.screen == "purchases" {
                vectraAccountCard()
                    .vectraAppear(index: 0, trigger: screenKey)

                if store.purchases.isEmpty {
                    VectraCard(padding: 14) {
                        VStack(alignment: .leading, spacing: 6) {
                            HStack(spacing: 8) {
                                VectraIconWell(symbol: "bag", tint: VectraTheme.textMuted, backgroundTint: VectraTheme.textMuted, size: 28)
                                Text("Покупок пока нет")
                                    .font(VectraTheme.ui(13.5, weight: .bold))
                                    .foregroundStyle(VectraTheme.textStrong)
                            }
                            Text("Купленные прокси, карты Vectra Pay и аккаунты появятся здесь и сохранятся в зашифрованном хранилище. Войдите в Vectra ID, чтобы восстановить покупки с других устройств.")
                                .font(VectraTheme.ui(11.5, weight: .regular))
                                .foregroundStyle(VectraTheme.textMuted)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    .vectraAppear(index: 1, trigger: screenKey)
                } else {
                    VectraCard(padding: 8) {
                        VStack(spacing: 4) {
                            ForEach(Array(store.purchases.enumerated()), id: \.element.id) { idx, item in
                                if idx > 0 { VectraDivider(verticalPadding: 1) }
                                let icon = item.kind == "vectra_card" ? "creditcard.fill" : item.kind == "claude_account" ? "sparkles" : "globe"
                                let tint: Color = item.kind == "claude_account" ? VectraTheme.warningLight : VectraTheme.cyanLight
                                let bgTint: Color = item.kind == "claude_account" ? VectraTheme.warning : VectraTheme.cyan
                                let protoBadge = item.kind == "proxy" ? item.activeProtocol.uppercased() : ""
                                let expState = classifyExpiry(item.expiresAt)
                                let subInfo: (text: String, color: Color) = {
                                    switch expState {
                                    case .active:
                                        return (item.expiresAt.map { "До \($0)" } ?? "Активно", VectraTheme.textMuted)
                                    case .expiringSoon(let days):
                                        return (item.expiresAt.map { "Истекает \($0) · \(days) дн." } ?? "Истекает через \(days) дн.", VectraTheme.warningLight)
                                    case .graceExpired:
                                        return (item.expiresAt.map { "Истёк \($0) · можно продлить" } ?? "Истёк · можно продлить", VectraTheme.warningLight)
                                    case .fullyExpired:
                                        return (item.expiresAt.map { "Срок истёк \($0)" } ?? "Срок истёк", VectraTheme.dangerText)
                                    }
                                }()
                                storeRow(icon: icon, tint: tint, bgTint: bgTint, title: item.title,
                                         subtitle: subInfo.text, subtitleColor: subInfo.color, trailing: protoBadge) {
                                    store.screen = "item:" + item.id
                                }
                            }
                        }
                    }
                    .vectraAppear(index: 1, trigger: screenKey)
                }
                VectraCard(padding: 12) {
                    VStack(alignment: .leading, spacing: 8) {
                        VectraSectionLabel("Код с Plati / Digiseller")
                        HStack(spacing: 6) {
                            TextField("16-значный код покупки…", text: $store.redeemCode)
                                .vectraField(mono: true)
                            Button(store.redeeming ? "…" : "Активировать") {
                                store.redeemDigisellerCode()
                            }
                            .buttonStyle(VectraTonalButtonStyle(compact: true, positive: false))
                            .disabled(store.redeeming || store.redeemCode.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                        }
                    }
                }
                .vectraAppear(index: 2, trigger: screenKey)
            } else if let current = store.screen, current.hasPrefix("item:"),
                      let item = store.purchases.first(where: { "item:" + $0.id == current }) {
                let parts = parseProxyLineParts(item.proxyLine)
                let expState = classifyExpiry(item.expiresAt)
                let isExpired = expState.isExpired
                let isFullyExpired = expState.isFullyExpired
                let expiryNotice = expiryNoticeText(item.expiresAt)
                let shown = store.revealedPasswordId == item.id
                let hasPrecedingCredentials = !(item.cardNumber?.isEmpty ?? true)
                    || !(item.cardExp?.isEmpty ?? true)
                    || !(item.cardCvc?.isEmpty ?? true)
                    || !(item.billingAddress?.isEmpty ?? true)
                    || !(item.accountEmail?.isEmpty ?? true)
                    || !(item.accountPass?.isEmpty ?? true)
                HStack(spacing: 8) {
                    Text(item.title)
                        .font(VectraTheme.ui(15.5, weight: .bold))
                        .foregroundStyle(VectraTheme.textStrong)
                    Spacer()
                    if item.kind == "proxy" {
                        Text(item.activeProtocol.uppercased())
                            .font(VectraTheme.ui(10.5, weight: .bold))
                            .foregroundStyle(VectraTheme.cyanLight)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 3)
                            .background(VectraTheme.cyan.opacity(0.16), in: RoundedRectangle(cornerRadius: VectraTheme.radiusXs, style: .continuous))
                    }
                }
                if let notice = expiryNotice {
                    VectraCard(tone: notice.isError ? VectraTheme.danger : VectraTheme.warning, padding: 10) {
                        HStack(spacing: 8) {
                            Image(systemName: "clock.badge.exclamationmark")
                                .font(.system(size: 13, weight: .semibold))
                                .foregroundStyle(notice.isError ? VectraTheme.dangerText : VectraTheme.warningLight)
                            Text(notice.text)
                                .font(VectraTheme.ui(11.5, weight: .medium))
                                .foregroundStyle(VectraTheme.textStrong)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
                VectraCard(padding: 6) {
                    VStack(spacing: 0) {
                        if let num = item.cardNumber, !num.isEmpty {
                            copyRow(label: "Номер карты", value: num, key: "num")
                            VectraDivider()
                        }
                        if let exp = item.cardExp, !exp.isEmpty {
                            copyRow(label: "Срок действия", value: exp, key: "exp")
                            VectraDivider()
                        }
                        if let cvc = item.cardCvc, !cvc.isEmpty {
                            secretCopyRow(label: "CVC", value: cvc, mask: "•••", key: "cvc", itemId: item.id, shown: shown)
                            if let addr = item.billingAddress, !addr.isEmpty {
                                VectraDivider()
                            }
                        }
                        if let addr = item.billingAddress, !addr.isEmpty {
                            copyRow(label: "Billing Address", value: addr, key: "addr")
                        }
                        if let email = item.accountEmail, !email.isEmpty {
                            copyRow(label: "Почта / Логин", value: email, key: "email")
                            if !(item.accountPass?.isEmpty ?? true) {
                                VectraDivider()
                            }
                        }
                        if let pass = item.accountPass, !pass.isEmpty {
                            secretCopyRow(label: "Пароль аккаунта", value: pass, mask: "••••••••••••", key: "pass", itemId: item.id, shown: shown)
                        }
                        if let line = item.proxyLine, !line.isEmpty {
                            if hasPrecedingCredentials {
                                VectraDivider()
                            }
                            let displayLine = shown ? line : maskedProxyLine(line)
                            copyRow(label: "Строка прокси (\(item.activeProtocol.uppercased()))", displayValue: displayLine, copyValue: line, key: "proxy")
                            if let p = parts {
                                VectraDivider()
                                copyRow(label: "Адрес (Host:Port)", value: p.hostPort, key: "hostport")
                                VectraDivider()
                                copyRow(label: "Логин прокси", value: p.username, key: "puser")
                                VectraDivider()
                                secretCopyRow(label: "Пароль прокси", value: p.password, mask: "••••••••••••", key: "ppass", itemId: item.id, shown: shown)
                            }
                        }
                    }
                }
                .vectraAppear(index: 0, trigger: screenKey)

                if isExpired, item.kind == "proxy", let oid = item.effectiveOrderId, (item.renewable ?? true) {
                    manageIPSection(item: item, oid: oid, promoted: true, isFullyExpired: isFullyExpired)
                        .vectraAppear(index: 1, trigger: screenKey)
                }

                if let line = item.proxyLine, !line.isEmpty {
                    connectProxySection(item: item, line: line, demoted: isExpired, disabled: isFullyExpired)
                        .vectraAppear(index: isExpired ? 2 : 1, trigger: screenKey)
                }

                if !isExpired, item.kind == "proxy", let oid = item.effectiveOrderId, (item.renewable ?? true) {
                    manageIPSection(item: item, oid: oid, promoted: false, isFullyExpired: false)
                        .vectraAppear(index: 2, trigger: screenKey)
                }

                if item.kind == "vectra_card", let oid = item.effectiveOrderId {
                    manageCardSection(item: item, oid: oid)
                        .vectraAppear(index: 1, trigger: screenKey)
                        .onAppear { store.startCardPollingIfNeeded(for: item) }
                        .onDisappear { store.stopCardPolling() }
                }

                let footerText: String = {
                    guard let exp = item.expiresAt, !exp.isEmpty else {
                        return "Хранится локально в зашифрованном хранилище."
                    }
                    if isExpired {
                        return "Срок истёк \(exp) · Хранится в зашифрованном хранилище."
                    }
                    return "Действует до \(exp) · Хранится в зашифрованном хранилище."
                }()
                Text(footerText)
                    .font(VectraTheme.ui(10.5, weight: .regular))
                    .foregroundStyle(VectraTheme.textMuted)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if !store.statusMessage.isEmpty {
                Text(store.statusMessage)
                    .font(VectraTheme.ui(11, weight: .medium))
                    .foregroundStyle(VectraTheme.cyanLight)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if store.isAwaitingPayment {
                HStack(spacing: 6) {
                    if StoreModel.validatedWebURL(store.pendingPaymentUrl) != nil {
                        Button("Открыть оплату") {
                            store.openPendingPayment()
                        }
                        .buttonStyle(VectraPrimaryButtonStyle(compact: true, fullWidth: true))
                    }
                    Button("Отменить") {
                        store.cancelPendingOrder()
                    }
                    .buttonStyle(VectraNeutralButtonStyle(compact: true))
                }
            }
        }
        .onAppear {
            store.resumePendingOrderIfNeeded()
        }
    }

    @ViewBuilder
    private func manageCardSection(item: StorePurchased, oid: String) -> some View {
        let stateRep = store.cardStates[oid]
        let isReloadable = (item.reloadable ?? false) || (stateRep?.reloadable == true)
        let balanceStr = stateRep?.balanceUsd.map { String(format: "$%.2f", $0) }
            ?? item.amountUsd.map { "$\($0).00" }
            ?? "—"

        VectraCard(tone: VectraTheme.cyan, padding: 10) {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    VectraSectionLabel("Баланс и коды 3DS")
                    Spacer()
                    Text(balanceStr)
                        .font(VectraTheme.mono(13.5, weight: .bold))
                        .foregroundStyle(VectraTheme.cyanLight)
                    Button("Обновить") {
                        store.refreshCardState(orderId: oid)
                    }
                    .buttonStyle(VectraNeutralButtonStyle(compact: true))
                }

                if let otp = stateRep?.latestOtp, !otp.code.isEmpty {
                    HStack(spacing: 8) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(otp.merchant.isEmpty ? "Код подтверждения 3DS" : "3DS · \(otp.merchant)")
                                .font(VectraTheme.ui(10.5, weight: .medium))
                                .foregroundStyle(VectraTheme.textMuted)
                            Text(otp.code)
                                .font(VectraTheme.mono(16, weight: .bold))
                                .foregroundStyle(VectraTheme.tealLight)
                        }
                        Spacer()
                        copyButton(key: "otp-\(oid)", value: otp.code, label: "3DS-код")
                    }
                    .padding(8)
                    .background(VectraTheme.bgDeep, in: RoundedRectangle(cornerRadius: VectraTheme.radiusMd, style: .continuous))
                    .overlay(RoundedRectangle(cornerRadius: VectraTheme.radiusMd, style: .continuous).strokeBorder(VectraTheme.teal.opacity(0.45), lineWidth: 1))
                } else {
                    Text(isReloadable
                         ? "Коды 3DS появятся здесь автоматически сразу после запроса оплаты в сервисе."
                         : "Одноразовая предоплаченная карта (без 3DS-пополнения).")
                        .font(VectraTheme.ui(11, weight: .regular))
                        .foregroundStyle(VectraTheme.textMuted)
                        .fixedSize(horizontal: false, vertical: true)
                }

                if isReloadable {
                    VectraSectionLabel("Пополнить карту")
                    HStack(spacing: 6) {
                        ForEach([10, 20, 50, 100], id: \.self) { amt in
                            Button("+$\(amt)") {
                                store.createOrder([
                                    "productId": "vectra_card_topup",
                                    "renewOrderId": oid,
                                    "amountUsd": amt
                                ])
                            }
                            .buttonStyle(VectraTonalButtonStyle(compact: true, fullWidth: true, positive: false))
                            .disabled(store.busy || store.isAwaitingPayment)
                        }
                    }
                }
            }
        }
    }

    @ViewBuilder
    private func connectProxySection(item: StorePurchased, line: String, demoted: Bool, disabled: Bool) -> some View {
        let isCommonActive = proxy.isLineActiveAsCommon(line)
        let connectTitle: String = {
            if item.kind == "proxy" {
                return isCommonActive ? "Подключён как общий" : "Подключить как общий"
            }
            return isCommonActive ? "Прокси подключён как общий" : "Подключить прокси как общий"
        }()
        VStack(alignment: .leading, spacing: 8) {
            let connectBtn = Button {
                proxy.useAsCommon(line: line, scheme: item.activeProtocol, country: item.country)
            } label: {
                HStack(spacing: 5) {
                    if isCommonActive {
                        Image(systemName: "checkmark.circle.fill")
                            .font(.system(size: 12, weight: .semibold))
                    }
                    Text(connectTitle)
                }
            }
            .disabled(proxy.busy || isCommonActive || disabled)

            if demoted {
                connectBtn.buttonStyle(VectraNeutralButtonStyle(fullWidth: true))
            } else {
                connectBtn.buttonStyle(VectraPrimaryButtonStyle(fullWidth: true))
            }

            VStack(alignment: .leading, spacing: 5) {
                VectraSectionLabel("Или назначить на сервис")
                HStack(spacing: 6) {
                    ForEach(ProxyClient.services, id: \.self) { svc in
                        let assigned = proxy.isLineAssigned(line, to: svc)
                        Button {
                            proxy.useForService(svc, line: line, scheme: item.activeProtocol, country: item.country)
                        } label: {
                            HStack(spacing: 3) {
                                if assigned {
                                    Image(systemName: "checkmark")
                                        .font(.system(size: 9.5, weight: .bold))
                                }
                                Text("Для \(svc)")
                                    .lineLimit(1)
                                    .minimumScaleFactor(0.78)
                            }
                            .frame(maxWidth: .infinity)
                        }
                        .buttonStyle(VectraTonalButtonStyle(compact: true, fullWidth: true, positive: assigned))
                        .disabled(proxy.busy || disabled)
                    }
                }
            }

            if proxy.busy {
                HStack(spacing: 6) {
                    ProgressView().controlSize(.small)
                    Text(proxy.profileMessage.isEmpty ? proxy.message : proxy.profileMessage)
                        .font(VectraTheme.ui(10.5, weight: .medium))
                        .foregroundStyle(VectraTheme.cyanLight)
                        .fixedSize(horizontal: false, vertical: true)
                }
            } else if !proxy.profileMessage.isEmpty {
                Text(proxy.profileMessage)
                    .font(VectraTheme.ui(10.5, weight: .medium))
                    .foregroundStyle(VectraTheme.cyanLight)
                    .fixedSize(horizontal: false, vertical: true)
            } else if !proxy.message.isEmpty {
                Text(proxy.message)
                    .font(VectraTheme.ui(10.5, weight: .regular))
                    .foregroundStyle(VectraTheme.textMuted)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    @ViewBuilder
    private func manageIPSection(item: StorePurchased, oid: String, promoted: Bool, isFullyExpired: Bool) -> some View {
        let nextProto = item.activeProtocol == "socks5" ? "http" : "socks5"
        VectraCard(tone: promoted ? VectraTheme.cyan : nil, padding: 10) {
            VStack(alignment: .leading, spacing: 8) {
                VectraSectionLabel("Управление этим IP")
                HStack(spacing: 8) {
                    let renew1 = Button("Продлить +1 мес") {
                        store.createOrder([
                            "productId": "proxy_renew",
                            "renewOrderId": oid,
                            "months": 1
                        ])
                    }
                    .disabled(store.busy || store.isAwaitingPayment)

                    let renew3 = Button("Продлить +3 мес") {
                        store.createOrder([
                            "productId": "proxy_renew",
                            "renewOrderId": oid,
                            "months": 3
                        ])
                    }
                    .disabled(store.busy || store.isAwaitingPayment)

                    if promoted {
                        renew1.buttonStyle(VectraPrimaryButtonStyle(compact: false, fullWidth: true))
                        renew3.buttonStyle(VectraTonalButtonStyle(compact: false, fullWidth: true, positive: false))
                    } else {
                        renew1.buttonStyle(VectraTonalButtonStyle(compact: false, fullWidth: true, positive: false))
                        renew3.buttonStyle(VectraTonalButtonStyle(compact: false, fullWidth: true, positive: false))
                    }
                }
                Button(store.switchingProtocol
                       ? "Переключаем…"
                       : "Переключить на \(nextProto.uppercased())") {
                    let oldLine = item.proxyLine ?? ""
                    store.switchProtocol(for: item, to: nextProto) { updated in
                        if let newLine = updated.proxyLine, !newLine.isEmpty {
                            proxy.replaceEndpoint(
                                oldLine: oldLine,
                                newLine: newLine,
                                scheme: updated.activeProtocol,
                                country: updated.country ?? item.country
                            )
                        }
                    }
                }
                .buttonStyle(VectraNeutralButtonStyle(compact: false, fullWidth: true))
                .disabled(store.switchingProtocol || proxy.busy || isFullyExpired)
                Text("Продление сохраняет текущий IP. Смена протокола доступна 1 раз в месяц.")
                    .font(VectraTheme.ui(10.5, weight: .regular))
                    .foregroundStyle(VectraTheme.textMuted)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private func partnerSymbol(_ icon: String?) -> String {
        switch (icon ?? "").lowercased() {
        case "shield", "verify", "kyc": return "checkmark.shield.fill"
        case "sparkles", "claude": return "sparkles"
        case "globe", "proxy": return "globe"
        case "card": return "creditcard.fill"
        case "key": return "key.fill"
        case "bolt": return "bolt.fill"
        default: return "checkmark.seal.fill"
        }
    }

    @ViewBuilder
    private func vectraAccountCard() -> some View {
        if let auth = store.auth {
            VectraCard(tone: VectraTheme.teal, padding: 10) {
                HStack(spacing: 10) {
                    VectraIconWell(symbol: "person.crop.circle.badge.checkmark", tint: VectraTheme.tealLight, backgroundTint: VectraTheme.teal, size: 30)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(auth.displayName)
                            .font(VectraTheme.ui(12.5, weight: .bold))
                            .foregroundStyle(VectraTheme.textStrong)
                        Text("Vectra ID подключён")
                            .font(VectraTheme.ui(10.5, weight: .regular))
                            .foregroundStyle(VectraTheme.textMuted)
                    }
                    Spacer(minLength: 4)
                    Button(store.syncing ? "…" : "Обновить") {
                        store.syncVectraPurchases(silent: false)
                    }
                    .buttonStyle(VectraTonalButtonStyle(compact: true, positive: false))
                    .disabled(store.syncing)
                    .accessibilityLabel("Обновить покупки Vectra ID")
                    Button("Выйти") {
                        store.logoutVectra()
                    }
                    .buttonStyle(VectraNeutralButtonStyle(compact: true))
                }
            }
        } else {
            VectraCard(padding: 10) {
                HStack(spacing: 10) {
                    VectraIconWell(symbol: "person.crop.circle", tint: VectraTheme.cyanLight, backgroundTint: VectraTheme.cyan, size: 30)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Vectra ID")
                            .font(VectraTheme.ui(12.5, weight: .bold))
                            .foregroundStyle(VectraTheme.textStrong)
                        Text("Восстановление покупок после переустановки")
                            .font(VectraTheme.ui(10.5, weight: .regular))
                            .foregroundStyle(VectraTheme.textMuted)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    Spacer(minLength: 4)
                    if store.authBusy {
                        HStack(spacing: 6) {
                            ProgressView().controlSize(.small)
                            Button("Отменить") {
                                store.cancelVectraLogin()
                            }
                            .buttonStyle(VectraNeutralButtonStyle(compact: true))
                        }
                    } else {
                        Button("Войти") {
                            store.startVectraLogin()
                        }
                        .buttonStyle(VectraTonalButtonStyle(compact: true, positive: false))
                    }
                }
            }
        }
    }

    private func storeRow(icon: String, tint: Color, bgTint: Color, title: String, subtitle: String,
                          subtitleColor: Color = VectraTheme.textMuted,
                          trailing: String = "", action: @escaping () -> Void) -> some View {
        VectraInteractiveRow(action: action) { hovered in
            HStack(spacing: 10) {
                VectraIconWell(symbol: icon, tint: tint, backgroundTint: bgTint, size: 30, highlighted: hovered)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(VectraTheme.ui(13, weight: .semibold))
                        .foregroundStyle(VectraTheme.textStrong)
                    Text(subtitle)
                        .font(VectraTheme.ui(11, weight: subtitleColor == VectraTheme.textMuted ? .regular : .medium))
                        .foregroundStyle(subtitleColor)
                        .fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 6)
                if !trailing.isEmpty {
                    Text(trailing)
                        .font(VectraTheme.ui(10.5, weight: .semibold))
                        .foregroundStyle(VectraTheme.cyanLight)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 2.5)
                        .background(VectraTheme.cyan.opacity(0.12), in: RoundedRectangle(cornerRadius: VectraTheme.radiusXs, style: .continuous))
                        .overlay(RoundedRectangle(cornerRadius: VectraTheme.radiusXs, style: .continuous).strokeBorder(VectraTheme.borderStrong.opacity(0.65), lineWidth: 1))
                }
                Image(systemName: "chevron.right")
                    .font(.system(size: 10.5, weight: .semibold))
                    .foregroundStyle(hovered ? VectraTheme.cyanLight : VectraTheme.textMuted)
                    .offset(x: hovered ? 3 : 0)
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 7)
        }
    }

    private func copyRow(label: String, value: String, key: String) -> some View {
        copyRow(label: label, displayValue: value, copyValue: value, key: key)
    }

    private func copyRow(label: String, displayValue: String, copyValue: String, key: String) -> some View {
        HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 2) {
                Text(label)
                    .font(VectraTheme.ui(10.5, weight: .medium))
                    .foregroundStyle(VectraTheme.textMuted)
                Text(displayValue)
                    .font(VectraTheme.mono(12, weight: .semibold))
                    .foregroundStyle(VectraTheme.textStrong)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            Spacer()
            copyButton(key: key, value: copyValue, label: label)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 8)
    }

    private func secretCopyRow(label: String, value: String, mask: String, key: String, itemId: String, shown: Bool) -> some View {
        HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 2) {
                Text(label)
                    .font(VectraTheme.ui(10.5, weight: .medium))
                    .foregroundStyle(VectraTheme.textMuted)
                Text(shown ? value : mask)
                    .font(VectraTheme.mono(12, weight: .semibold))
                    .foregroundStyle(VectraTheme.textStrong)
                    .lineLimit(1)
                    .id(shown ? "shown-\(key)-\(itemId)" : "hidden-\(key)-\(itemId)")
                    .transition(reduceMotion ? .opacity : .opacity.combined(with: .offset(y: 3)))
                    .animation(VectraMotion.control, value: shown)
            }
            Spacer()
            Button(shown ? "Скрыть" : "Показать") {
                withAnimation(reduceMotion ? nil : VectraMotion.control) {
                    store.revealedPasswordId = shown ? "" : itemId
                }
            }
            .buttonStyle(VectraNeutralButtonStyle(compact: true))
            .accessibilityLabel(shown ? "Скрыть \(label)" : "Показать \(label)")
            copyButton(key: key, value: value, label: label)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 8)
    }

    private func copyButton(key: String, value: String, label: String = "") -> some View {
        let copied = store.copiedKey == key
        return Button {
            withAnimation(reduceMotion ? nil : VectraMotion.pop) {
                store.copyText(value, key: key)
            }
        } label: {
            HStack(spacing: 4) {
                if copied {
                    Image(systemName: "checkmark")
                        .font(.system(size: 10, weight: .bold))
                        .transition(.scale.combined(with: .opacity))
                }
                Text(copied ? "Скопировано" : "Копировать")
            }
        }
        .buttonStyle(VectraTonalButtonStyle(compact: true, positive: copied))
        .accessibilityLabel(label.isEmpty ? "Копировать" : "Копировать \(label)")
    }

    private func orderButton(available: Bool, disabled: Bool = false, title: String, action: @escaping () -> Void) -> some View {
        if available {
            return AnyView(
                Button(action: action) {
                    Text(title)
                }
                .buttonStyle(VectraPrimaryButtonStyle(fullWidth: true))
                .disabled(store.busy || store.isAwaitingPayment || disabled)
            )
        }
        return AnyView(
            Text(title)
                .font(VectraTheme.ui(12.5, weight: .semibold))
                .foregroundStyle(VectraTheme.textMuted)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 9)
                .background(VectraTheme.bgDeep.opacity(0.75), in: RoundedRectangle(cornerRadius: VectraTheme.radiusMd, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: VectraTheme.radiusMd, style: .continuous).strokeBorder(VectraTheme.borderMuted, lineWidth: 1))
        )
    }
}
