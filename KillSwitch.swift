import SwiftUI

final class KillSwitch:ObservableObject {
    @Published private(set) var state=DirectRouteLock.read()
    @Published private(set) var busy=false
    @Published private(set) var message=""
    @Published private(set) var verified=false
    @Published private(set) var checking=false
    private var revision=0
    func refresh() {
        revision += 1
        let version=revision
        state=DirectRouteLock.read()
        checking = state == .on
        guard checking else {verified=false;return}
        DispatchQueue.global(qos:.utility).async {
            let valid=DirectRouteLock.hosts.allSatisfy(DirectRouteLock.resolvesLocally)
            DispatchQueue.main.async {
                guard self.revision==version else {return}
                self.verified=valid;self.checking=false
            }
        }
    }
    private var request = UUID()
    func set(_ enabled:Bool) { apply(enabled) { _ in } }
    func apply(_ enabled:Bool, completion:@escaping(Bool)->Void) {
        guard !busy else {completion(false);return}
        let before=DirectRouteLock.read()
        if before == (enabled ? .on : .off) {refresh();completion(true);return}
        guard before == .off || before == .on || before == .needsUpgrade else {
            message="В hosts уже есть изменённые записи Guard."
            completion(false);return
        }
        busy=true;message=""
        let connectionID = UUID()
        request = connectionID
        let connection = NSXPCConnection(machServiceName: guardServiceName, options: .privileged)
        connection.remoteObjectInterface = NSXPCInterface(with: GuardRuleControl.self)
        func finish(_ error: String) {
            DispatchQueue.main.async {
                guard self.busy, self.request == connectionID else { return }
                connection.invalidate()
                self.busy = false
                self.refresh()
                let applied = self.state == (enabled ? .on : .off)
                self.message = applied ? "" : (error.isEmpty ? "Изменение системного маршрута не подтверждено." : error)
                completion(applied)
            }
        }
        let missing = "Компонент защиты устарел или недоступен. Переустановите AI Exit Guard из установочного файла."
        connection.invalidationHandler = { finish(missing) }
        connection.interruptionHandler = { finish(missing) }
        connection.resume()
        let remote = connection.remoteObjectProxyWithErrorHandler { _ in finish(missing) } as? GuardRuleControl
        remote?.setProtection(enabled) { ok in
            finish(ok ? "" : "Компонент защиты не смог применить правило. Проверьте записи в hosts.")
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 12) {
            finish("Компонент защиты не ответил вовремя. Откройте панель ещё раз, чтобы проверить правило.")
        }
    }
}

struct KillSwitchCard:View {
    @ObservedObject var lock:KillSwitch
    @ObservedObject var proxy:ProxyClient
    private var title:String {
        if lock.busy {return "Применяем…"}
        switch lock.state {
        case .on:return lock.verified ? (proxy.ready ? "Включён" : "Прямой выход закрыт") : (lock.checking ? "Проверяем адреса" : "Обход DNS")
        case .off:return "Выключен"
        case .needsUpgrade:return "Требуется обновление правил"
        case .conflict,.unknown:return "Проверьте настройку"
        }
    }
    private var detail:String {
        if !lock.message.isEmpty {return lock.message}
        switch lock.state {
        case .on:
            if !lock.verified && !lock.checking {return "Система вернула внешний адрес. Пока отложите вход."}
            return "Защищены основные адреса ИИ в системном DNS."
        case .off:return "Приложения могут подключаться к ИИ напрямую."
        case .needsUpgrade:return "Включите защиту, чтобы обновить список адресов в hosts."
        case .conflict,.unknown:return "Guard не смог подтвердить системное правило."
        }
    }
    var body:some View {
        let active = lock.state == .on
        let warn = lock.state == .conflict || lock.state == .unknown || (active && !lock.verified && !lock.checking)
        VectraCard(tone: warn ? VectraTheme.warning : (active ? VectraTheme.teal : nil), padding: 12) {
            VStack(alignment:.leading,spacing:6) {
                HStack(spacing: 8) {
                    VectraIconWell(
                        symbol: "shield.lefthalf.filled",
                        tint: warn ? VectraTheme.warningLight : (active ? VectraTheme.tealLight : VectraTheme.cyanLight),
                        backgroundTint: warn ? VectraTheme.warning : (active ? VectraTheme.teal : VectraTheme.cyan),
                        size: 26
                    )
                    Text("Защита от обхода")
                        .font(VectraTheme.ui(12.5, weight: .semibold))
                        .foregroundStyle(VectraTheme.textStrong)
                    Spacer(minLength: 4)
                    VectraBadge(
                        text: title,
                        accent: warn ? VectraTheme.warning : (active ? VectraTheme.teal : VectraTheme.textMuted),
                        textColor: warn ? VectraTheme.warningLight : (active ? VectraTheme.tealLight : VectraTheme.textMuted),
                        muted: !active && !warn
                    )
                    Toggle("Запретить прямой выход к ИИ",isOn:Binding(get:{lock.state == .on},set:lock.set))
                        .labelsHidden().toggleStyle(VectraToggleStyle())
                        .disabled(lock.busy || lock.state == .conflict || lock.state == .unknown)
                }
                Text(detail)
                    .font(VectraTheme.ui(11, weight: .regular))
                    .foregroundStyle(VectraTheme.textMuted)
                    .fixedSize(horizontal:false,vertical:true)
            }
        }
    }
}
