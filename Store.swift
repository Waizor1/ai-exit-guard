import AppKit
import SwiftUI

struct StoreProduct: Codable, Identifiable {
    let id: String
    let title: String
    let subtitle: String
    let available: Bool
    let priceLabel: String?
    let countries: [String]?
    let amountsUsd: [Int]?
    let months: [Int]?
    let bundleLabel: String?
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

enum StoreVault {
    private static let vaultName = "store"
    static func load() -> [StorePurchased] {
        guard let data = try? LocalVault.read(name: vaultName),
              let decoded = try? JSONDecoder().decode([StorePurchased].self, from: data) else {
            return []
        }
        return decoded
    }
    static func save(_ items: [StorePurchased]) {
        guard let data = try? JSONEncoder().encode(items) else { return }
        try? LocalVault.save(data, name: vaultName)
    }
}

final class StoreModel: ObservableObject {
    @Published var screen: String? = nil
    @Published var products: [StoreProduct] = [
        StoreProduct(id: "proxy", title: "Чистый прокси", subtitle: "Статический IP без скачков и банов",
                     available: false, priceLabel: nil,
                     countries: ["Нидерланды", "Германия", "США", "Финляндия", "Великобритания", "Сингапур", "Япония"],
                     amountsUsd: nil, months: [1, 3], bundleLabel: nil),
        StoreProduct(id: "vectra_card", title: "Карта Vectra Pay", subtitle: "Для оплаты Claude, ChatGPT и Cursor",
                     available: false, priceLabel: nil, countries: nil, amountsUsd: [20, 100, 200], months: nil, bundleLabel: nil),
        StoreProduct(id: "claude_account", title: "Аккаунт Claude", subtitle: "Верифицированный · можно сразу с IP",
                     available: false, priceLabel: nil, countries: nil, amountsUsd: nil, months: nil, bundleLabel: "Добавить личный IP")
    ]
    @Published var purchases: [StorePurchased] = []
    @Published var selectedCountry = "Нидерланды"
    @Published var countryQuery = ""
    @Published var selectedMonths = 1
    @Published var selectedAmount = 20
    @Published var includePersonalIP = true
    @Published var busy = false
    @Published var statusMessage = ""
    @Published var copiedKey = ""
    @Published var revealedPasswordId = ""
    private var pollTimer: Timer?
    private static let pendingOrderKey = "guardStorePendingOrderId"

    init() {
        purchases = StoreVault.load()
    }

    var isOpen: Bool { screen != nil }

    func open(_ target: String = "list", onPaid: ((StorePurchased) -> Void)? = nil) {
        statusMessage = ""
        screen = target
        refreshCatalog()
        if let savedOrderId = UserDefaults.standard.string(forKey: Self.pendingOrderKey),
           !savedOrderId.isEmpty, pollTimer == nil {
            statusMessage = "Проверяем незавершённую оплату…"
            startPolling(orderId: savedOrderId) { item in
                onPaid?(item)
            }
        }
    }

    func goBack() {
        pollTimer?.invalidate()
        pollTimer = nil
        statusMessage = ""
        guard let current = screen else { return }
        if current == "list" {
            screen = nil
        } else if current.hasPrefix("item:") {
            screen = "purchases"
        } else {
            screen = "list"
        }
    }

    func product(_ id: String) -> StoreProduct? {
        products.first { $0.id == id }
    }

    func copyText(_ text: String, key: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
        copiedKey = key
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.3) { [weak self] in
            if self?.copiedKey == key { self?.copiedKey = "" }
        }
    }

    func refreshCatalog() {
        DispatchQueue.global(qos: .utility).async { [weak self] in
            let p = Process()
            p.executableURL = Bundle.main.resourceURL?.appendingPathComponent("guard")
            p.arguments = ["store-catalog"]
            let out = Pipe()
            p.standardOutput = out
            p.standardError = Pipe()
            guard (try? p.run()) != nil else { return }
            let data = out.fileHandleForReading.readDataToEndOfFile()
            p.waitUntilExit()
            guard let line = data.split(separator: 10).last,
                  let report = try? JSONDecoder().decode(StoreCatalogReport.self, from: Data(line)),
                  let items = report.products, !items.isEmpty else { return }
            DispatchQueue.main.async {
                guard let self else { return }
                self.products = items
                if let list = items.first(where: { $0.id == "proxy" })?.countries,
                   !list.isEmpty, !list.contains(self.selectedCountry) {
                    self.selectedCountry = list[0]
                }
            }
        }
    }

    func createOrder(_ payload: [String: Any], onPaid: @escaping (StorePurchased) -> Void) {
        guard !busy,
              let jsonData = try? JSONSerialization.data(withJSONObject: payload),
              let jsonStr = String(data: jsonData, encoding: .utf8) else { return }
        busy = true
        statusMessage = "Создаём заказ…"
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let p = Process()
            p.executableURL = Bundle.main.resourceURL?.appendingPathComponent("guard")
            p.arguments = ["store-order", jsonStr]
            let out = Pipe()
            p.standardOutput = out
            p.standardError = Pipe()
            var report: StoreOrderReport?
            if (try? p.run()) != nil {
                let data = out.fileHandleForReading.readDataToEndOfFile()
                p.waitUntilExit()
                if let line = data.split(separator: 10).last {
                    report = try? JSONDecoder().decode(StoreOrderReport.self, from: Data(line))
                }
            }
            DispatchQueue.main.async {
                guard let self else { return }
                self.busy = false
                guard let report, (report.rc ?? 1) == 0, let orderId = report.orderId,
                      let urlStr = report.paymentUrl, let url = URL(string: urlStr) else {
                    self.statusMessage = report?.detail ?? "Сервис оплаты скоро заработает."
                    return
                }
                NSWorkspace.shared.open(url)
                UserDefaults.standard.set(orderId, forKey: Self.pendingOrderKey)
                self.statusMessage = "Ждём подтверждения оплаты…"
                self.startPolling(orderId: orderId, onPaid: onPaid)
            }
        }
    }

    private func startPolling(orderId: String, onPaid: @escaping (StorePurchased) -> Void) {
        pollTimer?.invalidate()
        var attempts = 0
        pollTimer = Timer.scheduledTimer(withTimeInterval: 3, repeats: true) { [weak self] timer in
            guard let self else { timer.invalidate(); return }
            attempts += 1
            if attempts > 120 {
                timer.invalidate()
                self.pollTimer = nil
                self.statusMessage = "Время ожидания оплаты истекло."
                return
            }
            DispatchQueue.global(qos: .utility).async {
                let p = Process()
                p.executableURL = Bundle.main.resourceURL?.appendingPathComponent("guard")
                p.arguments = ["store-poll", orderId]
                let out = Pipe()
                p.standardOutput = out
                p.standardError = Pipe()
                guard (try? p.run()) != nil else { return }
                let data = out.fileHandleForReading.readDataToEndOfFile()
                p.waitUntilExit()
                guard let line = data.split(separator: 10).last,
                      let rep = try? JSONDecoder().decode(StoreOrderReport.self, from: Data(line)) else { return }
                DispatchQueue.main.async {
                    if rep.state == "paid", let item = rep.item {
                        timer.invalidate()
                        self.pollTimer = nil
                        UserDefaults.standard.removeObject(forKey: Self.pendingOrderKey)
                        if !self.purchases.contains(where: { $0.id == item.id }) {
                            self.purchases.insert(item, at: 0)
                            StoreVault.save(self.purchases)
                        }
                        self.statusMessage = "Готово! Сохранено в «Мои покупки»."
                        self.screen = "item:" + item.id
                        onPaid(item)
                    } else if rep.state == "expired" || rep.state == "error" {
                        timer.invalidate()
                        self.pollTimer = nil
                        UserDefaults.standard.removeObject(forKey: Self.pendingOrderKey)
                        self.statusMessage = rep.detail ?? "Заказ не оплачен."
                    } else if let detail = rep.detail, !detail.isEmpty {
                        self.statusMessage = detail
                    }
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
                VectraCard(padding: 8) {
                    VectraSectionLabel("Каталог Vectra")
                        .padding(.horizontal, 6)
                        .padding(.top, 4)
                        .padding(.bottom, 6)
                    VStack(spacing: 4) {
                        storeRow(icon: "globe", tint: VectraTheme.cyanLight, bgTint: VectraTheme.cyan, title: "Чистый прокси",
                                 subtitle: "Статический IP без скачков и банов",
                                 trailing: store.product("proxy")?.priceLabel ?? "") { store.screen = "proxy" }
                        VectraDivider(verticalPadding: 1)
                        storeRow(icon: "creditcard.fill", tint: VectraTheme.cyanLight, bgTint: VectraTheme.cyanDark, title: "Карта Vectra Pay",
                                 subtitle: "Для оплаты Claude, ChatGPT и Cursor",
                                 trailing: store.product("vectra_card")?.priceLabel ?? "") { store.screen = "card" }
                        VectraDivider(verticalPadding: 1)
                        storeRow(icon: "sparkles", tint: VectraTheme.warningLight, bgTint: VectraTheme.warning, title: "Аккаунт Claude",
                                 subtitle: "Верифицированный · можно сразу с IP",
                                 trailing: store.product("claude_account")?.priceLabel ?? "") { store.screen = "claude" }
                    }
                }
                .vectraAppear(index: 0, trigger: screenKey)

                VectraCard(padding: 8) {
                    storeRow(icon: "checkmark.seal.fill", tint: VectraTheme.tealLight, bgTint: VectraTheme.teal, title: "Мои покупки",
                             subtitle: "Карты, аккаунты и прокси",
                             trailing: store.purchases.isEmpty ? "" : "\(store.purchases.count)") {
                        store.screen = "purchases"
                    }
                }
                .vectraAppear(index: 1, trigger: screenKey)
            } else if store.screen == "proxy" {
                let prod = store.product("proxy")
                let allCountries = prod?.countries ?? ["Нидерланды", "Германия", "США", "Финляндия", "Великобритания", "Сингапур", "Япония"]
                let query = store.countryQuery.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                let filtered = query.isEmpty ? allCountries : allCountries.filter { $0.lowercased().contains(query) }
                let countries = filtered.isEmpty ? allCountries : filtered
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
                                    Text("\(allCountries.count) стран")
                                        .font(VectraTheme.ui(10.5, weight: .medium))
                                        .foregroundStyle(VectraTheme.textMuted)
                                }
                            }
                            if allCountries.count > 10 {
                                TextField("Поиск страны…", text: $store.countryQuery)
                                    .vectraField()
                                    .onChange(of: store.countryQuery) { newVal in
                                        let q = newVal.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                                        if !q.isEmpty, let first = allCountries.first(where: { $0.lowercased().contains(q) }) {
                                            store.selectedCountry = first
                                        }
                                    }
                            }
                            Picker("Страна", selection: $store.selectedCountry) {
                                ForEach(countries, id: \.self) { Text($0).tag($0) }
                            }
                            .labelsHidden()
                            .frame(maxWidth: .infinity, alignment: .leading)
                        }
                        VStack(alignment: .leading, spacing: 6) {
                            VectraSectionLabel("Срок")
                            VectraSegmentedControl(
                                options: [("1 месяц", 1), ("3 месяца", 3)],
                                selection: $store.selectedMonths
                            )
                        }
                    }
                }
                .vectraAppear(index: 1, trigger: screenKey)
                let priceHint = prod?.priceLabel.map { " · \($0)" } ?? ""
                orderButton(available: prod?.available == true,
                            title: prod?.available == true ? "Оплатить\(priceHint)" : "Оплатить · Скоро") {
                    store.createOrder(["productId": "proxy", "country": store.selectedCountry, "months": store.selectedMonths]) { item in
                        if let line = item.proxyLine, !line.isEmpty {
                            proxy.addPurchasedProxy(country: item.country ?? store.selectedCountry, line: line, bindService: item.bindService)
                        }
                    }
                }
                .vectraAppear(index: 2, trigger: screenKey)
                Text("После оплаты прокси сам добавится в Guard и подключится.")
                    .font(VectraTheme.ui(11, weight: .regular))
                    .foregroundStyle(VectraTheme.textMuted)
                    .fixedSize(horizontal: false, vertical: true)
            } else if store.screen == "card" {
                let prod = store.product("vectra_card")
                let amounts = prod?.amountsUsd ?? [20, 100, 200]
                VectraCard(tone: VectraTheme.cyan, featured: true, padding: 12) {
                    HStack(spacing: 10) {
                        VectraIconWell(symbol: "creditcard.fill", tint: VectraTheme.cyanLight, backgroundTint: VectraTheme.cyan, size: 34)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Карта Vectra Pay")
                                .font(VectraTheme.ui(15, weight: .bold))
                                .foregroundStyle(VectraTheme.textStrong)
                            Text("Предоплаченная Visa с готовым Billing Address под оплату ИИ.")
                                .font(VectraTheme.ui(11.5, weight: .regular))
                                .foregroundStyle(VectraTheme.textMuted)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
                .vectraAppear(index: 0, trigger: screenKey)
                VectraCard(padding: 12) {
                    VStack(alignment: .leading, spacing: 6) {
                        VectraSectionLabel("Номинал")
                        VectraSegmentedControl(
                            options: amounts.map { ("$\($0)", $0) },
                            selection: $store.selectedAmount
                        )
                    }
                }
                .vectraAppear(index: 1, trigger: screenKey)
                let priceHint = prod?.priceLabel.map { " · \($0)" } ?? ""
                orderButton(available: prod?.available == true,
                            title: prod?.available == true ? "Выпустить карту\(priceHint)" : "Выпустить карту · Скоро") {
                    store.createOrder(["productId": "vectra_card", "amountUsd": store.selectedAmount]) { _ in }
                }
                .vectraAppear(index: 2, trigger: screenKey)
                Text("После оплаты карта появится в «Мои покупки» с копированием в 1 клик.")
                    .font(VectraTheme.ui(11, weight: .regular))
                    .foregroundStyle(VectraTheme.textMuted)
                    .fixedSize(horizontal: false, vertical: true)
            } else if store.screen == "claude" {
                let prod = store.product("claude_account")
                VectraCard(tone: VectraTheme.warning, padding: 12) {
                    HStack(spacing: 10) {
                        VectraIconWell(symbol: "sparkles", tint: VectraTheme.warningLight, backgroundTint: VectraTheme.warning, size: 34)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Аккаунт Claude")
                                .font(VectraTheme.ui(15, weight: .bold))
                                .foregroundStyle(VectraTheme.textStrong)
                            Text("Верифицированный аккаунт с доступом к почте.")
                                .font(VectraTheme.ui(11.5, weight: .regular))
                                .foregroundStyle(VectraTheme.textMuted)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
                .vectraAppear(index: 0, trigger: screenKey)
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
                            .labelsHidden().toggleStyle(.switch).controlSize(.small)
                    }
                }
                .vectraAppear(index: 1, trigger: screenKey)
                let priceHint = prod?.priceLabel.map { " · \($0)" } ?? ""
                orderButton(available: prod?.available == true,
                            title: prod?.available == true ? "Оплатить\(priceHint)" : "Оплатить · Скоро") {
                    store.createOrder(["productId": "claude_account", "withProxy": store.includePersonalIP]) { item in
                        if let line = item.proxyLine, !line.isEmpty {
                            proxy.addPurchasedProxy(country: item.country ?? "US", line: line, bindService: item.bindService ?? "Claude")
                        }
                    }
                }
                .vectraAppear(index: 2, trigger: screenKey)
                Text("Логин, пароль и почта сохранятся в «Мои покупки».")
                    .font(VectraTheme.ui(11, weight: .regular))
                    .foregroundStyle(VectraTheme.textMuted)
                    .fixedSize(horizontal: false, vertical: true)
            } else if store.screen == "purchases" {
                if store.purchases.isEmpty {
                    VectraCard(padding: 14) {
                        VStack(alignment: .leading, spacing: 6) {
                            HStack(spacing: 8) {
                                VectraIconWell(symbol: "bag", tint: VectraTheme.textMuted, backgroundTint: VectraTheme.textMuted, size: 28)
                                Text("Покупок пока нет")
                                    .font(VectraTheme.ui(13.5, weight: .bold))
                                    .foregroundStyle(VectraTheme.textStrong)
                            }
                            Text("Купленные прокси, карты Vectra Pay и аккаунты появятся здесь и сохранятся локально в зашифрованном хранилище.")
                                .font(VectraTheme.ui(11.5, weight: .regular))
                                .foregroundStyle(VectraTheme.textMuted)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                    }
                    .vectraAppear(index: 0, trigger: screenKey)
                } else {
                    VectraCard(padding: 8) {
                        VStack(spacing: 4) {
                            ForEach(Array(store.purchases.enumerated()), id: \.element.id) { idx, item in
                                if idx > 0 { VectraDivider(verticalPadding: 1) }
                                let icon = item.kind == "vectra_card" ? "creditcard.fill" : item.kind == "claude_account" ? "sparkles" : "globe"
                                let tint: Color = item.kind == "claude_account" ? VectraTheme.warningLight : VectraTheme.cyanLight
                                let bgTint: Color = item.kind == "claude_account" ? VectraTheme.warning : VectraTheme.cyan
                                storeRow(icon: icon, tint: tint, bgTint: bgTint, title: item.title,
                                         subtitle: item.expiresAt.map { "До " + $0 } ?? "Активно") {
                                    store.screen = "item:" + item.id
                                }
                            }
                        }
                    }
                    .vectraAppear(index: 0, trigger: screenKey)
                }
            } else if let current = store.screen, current.hasPrefix("item:"),
                      let item = store.purchases.first(where: { "item:" + $0.id == current }) {
                Text(item.title)
                    .font(VectraTheme.ui(15.5, weight: .bold))
                    .foregroundStyle(VectraTheme.textStrong)
                VectraCard(padding: 6) {
                    VStack(spacing: 0) {
                        if let num = item.cardNumber, !num.isEmpty {
                            copyRow(label: "Номер карты", value: num, key: "num")
                            VectraDivider()
                        }
                        if let exp = item.cardExp, !exp.isEmpty {
                            let cvc = item.cardCvc ?? ""
                            copyRow(label: "Срок и CVC", value: cvc.isEmpty ? exp : "\(exp) · \(cvc)", key: "exp")
                            VectraDivider()
                        }
                        if let addr = item.billingAddress, !addr.isEmpty {
                            copyRow(label: "Billing Address", value: addr, key: "addr")
                        }
                        if let email = item.accountEmail, !email.isEmpty {
                            copyRow(label: "Почта / Логин", value: email, key: "email")
                            VectraDivider()
                        }
                        if let pass = item.accountPass, !pass.isEmpty {
                            let shown = store.revealedPasswordId == item.id
                            HStack(spacing: 8) {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("Пароль")
                                        .font(VectraTheme.ui(10.5, weight: .medium))
                                        .foregroundStyle(VectraTheme.textMuted)
                                    Text(shown ? pass : "••••••••••••")
                                        .font(VectraTheme.mono(12, weight: .semibold))
                                        .foregroundStyle(VectraTheme.textStrong)
                                        .blur(radius: (!reduceMotion && !shown) ? 0 : 0)
                                        .id(shown ? "shown-\(item.id)" : "hidden-\(item.id)")
                                        .transition(reduceMotion ? .opacity : .opacity.combined(with: .offset(y: 3)))
                                        .animation(VectraMotion.control, value: shown)
                                }
                                Spacer()
                                Button(shown ? "Скрыть" : "Показать") {
                                    withAnimation(reduceMotion ? nil : VectraMotion.control) {
                                        store.revealedPasswordId = shown ? "" : item.id
                                    }
                                }
                                .buttonStyle(VectraNeutralButtonStyle(compact: true))
                                copyButton(key: "pass", value: pass)
                            }
                            .padding(.horizontal, 8)
                            .padding(.vertical, 8)
                        }
                        if let line = item.proxyLine, !line.isEmpty {
                            copyRow(label: "Строка прокси", value: line, key: "proxy")
                        }
                    }
                }
                .vectraAppear(index: 0, trigger: screenKey)
                if let line = item.proxyLine, !line.isEmpty {
                    Button(item.bindService.map { "Привязать прокси к \($0)" } ?? "Подключить этот прокси") {
                        proxy.addPurchasedProxy(country: item.country ?? "", line: line, bindService: item.bindService)
                    }
                    .buttonStyle(VectraPrimaryButtonStyle(fullWidth: true))
                    .vectraAppear(index: 1, trigger: screenKey)
                }
                Text("Хранится локально в зашифрованном хранилище.")
                    .font(VectraTheme.ui(10.5, weight: .regular))
                    .foregroundStyle(VectraTheme.textMuted)
            }
            if !store.statusMessage.isEmpty {
                Text(store.statusMessage)
                    .font(VectraTheme.ui(11, weight: .medium))
                    .foregroundStyle(VectraTheme.cyanLight)
            }
        }
        .onAppear {
            if let savedId = UserDefaults.standard.string(forKey: "guardStorePendingOrderId"),
               !savedId.isEmpty {
                store.open(store.screen ?? "list") { item in
                    if let line = item.proxyLine, !line.isEmpty {
                        proxy.addPurchasedProxy(country: item.country ?? "", line: line, bindService: item.bindService)
                    }
                }
            }
        }
    }

    private func storeRow(icon: String, tint: Color, bgTint: Color, title: String, subtitle: String,
                          trailing: String = "", action: @escaping () -> Void) -> some View {
        VectraInteractiveRow(action: action) { hovered in
            HStack(spacing: 10) {
                VectraIconWell(symbol: icon, tint: tint, backgroundTint: bgTint, size: 30, highlighted: hovered)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title)
                        .font(VectraTheme.ui(13, weight: .semibold))
                        .foregroundStyle(VectraTheme.textStrong)
                    Text(subtitle)
                        .font(VectraTheme.ui(11, weight: .regular))
                        .foregroundStyle(VectraTheme.textMuted)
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
        HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 2) {
                Text(label)
                    .font(VectraTheme.ui(10.5, weight: .medium))
                    .foregroundStyle(VectraTheme.textMuted)
                Text(value)
                    .font(VectraTheme.mono(12, weight: .semibold))
                    .foregroundStyle(VectraTheme.textStrong)
                    .lineLimit(1)
            }
            Spacer()
            copyButton(key: key, value: value)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 8)
    }

    private func copyButton(key: String, value: String) -> some View {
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
    }

    private func orderButton(available: Bool, title: String, action: @escaping () -> Void) -> some View {
        if available {
            return AnyView(
                Button(action: action) {
                    Text(title)
                }
                .buttonStyle(VectraPrimaryButtonStyle(fullWidth: true))
                .disabled(store.busy)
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
