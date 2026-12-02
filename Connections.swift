import Combine
import Darwin
import SwiftUI

struct ConnectionRow:Decodable, Identifiable {
    let App,Domain,Route:String
    let Count:Int
    var id: [String] { [App, Domain, Route] }
    var routeTitle: String {
        switch Route {
        case "guard": return "Через Guard"
        case "outside": return "Возможен прямой выход"
        default: return "Через Guard"
        }
    }

}

struct ConnectionSnapshot:Decodable {
    let Rows:[ConnectionRow]
    let Registry,DNS:Bool
}

final class ConnectionList:ObservableObject {
    @Published var result:ConnectionSnapshot?
    @Published var updated:Date?
    @Published var failed=false
    private var busy=false

    func refresh(socket:String?) {
        guard !busy else{return}
        busy=true
        let executable=Bundle.main.resourceURL?.appendingPathComponent("guard")
        DispatchQueue.global(qos:.utility).async {
            var snapshot:ConnectionSnapshot?
            if let executable {
                let p=Process(),output=Pipe()
                p.executableURL=executable;p.arguments=["activity"]
                var env=ProcessInfo.processInfo.environment
                env["AI_GUARD_ACTIVITY_SOCKET"]=socket
                p.environment=env;p.standardOutput=output;p.standardError=FileHandle.nullDevice
                let done=DispatchSemaphore(value:0)
                p.terminationHandler={ _ in done.signal() }
                if (try? p.run()) != nil {
                    let readGroup=DispatchGroup()
                    let dataLock=NSLock()
                    var collected=Data()
                    readGroup.enter()
                    DispatchQueue.global(qos:.utility).async {
                        let d=output.fileHandleForReading.readDataToEndOfFile()
                        try? output.fileHandleForReading.close()
                        dataLock.lock()
                        collected=d
                        dataLock.unlock()
                        readGroup.leave()
                    }
                    var timedOut=false
                    if done.wait(timeout:.now()+20) == .timedOut {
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
                    let data=collected
                    dataLock.unlock()
                    if !timedOut && p.terminationStatus==0 {snapshot=try? JSONDecoder().decode(ConnectionSnapshot.self,from:data)}
                }
            }
            let captured=snapshot
            DispatchQueue.main.async {
                if let captured { self.result=captured; self.updated=Date() }
                self.failed=captured==nil;self.busy=false
            }
        }
    }
}

// Kept self-contained so tests/check_connections.swift compiles standalone.
private enum VectraConnPalette {
    static let bgApp = Color(red: 22/255, green: 27/255, blue: 34/255)        // #161B22
    static let surface = Color(red: 33/255, green: 38/255, blue: 45/255)     // #21262D
    static let bgDeep = Color(red: 13/255, green: 17/255, blue: 23/255)      // #0D1117
    static let border = Color(red: 72/255, green: 79/255, blue: 88/255)      // #484F58
    static let borderMuted = Color(red: 139/255, green: 148/255, blue: 158/255, opacity: 0.20)
    static let textStrong = Color.white
    static let text = Color(red: 201/255, green: 209/255, blue: 217/255)     // #C9D1D9
    static let textMuted = Color(red: 139/255, green: 148/255, blue: 158/255)// #8B949E
    static let cyanLight = Color(red: 102/255, green: 217/255, blue: 232/255)// #66D9E8
    static let tealLight = Color(red: 32/255, green: 201/255, blue: 151/255) // #20C997
    static let warningLight = Color(red: 255/255, green: 169/255, blue: 77/255) // #FFA94D
    static let rowFill = Color.white.opacity(0.04)
}

struct ConnectionReport: View {
    let report: ConnectionSnapshot
    let height: CGFloat
    var body: some View {
        let groups = Dictionary(grouping: report.Rows, by: \.App)
        VStack(alignment: .leading, spacing: 8) {
            Text("Приложений: \(groups.count)  ·  Соединений: \(report.Rows.reduce(0) { $0 + $1.Count })")
                .font(.system(size: 11.5, weight: .semibold, design: .monospaced)).monospacedDigit()
                .foregroundStyle(VectraConnPalette.cyanLight)
            if groups.isEmpty {
                Text("Откройте ИИ-сервис, чтобы увидеть его подключения.")
                    .font(.system(size: 12))
                    .foregroundStyle(VectraConnPalette.textMuted)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .frame(height: height)
            } else {
                let sortedApps = groups.keys.sorted()
                ScrollView {
                    VStack(alignment: .leading, spacing: 12) {
                        ForEach(Array(sortedApps.enumerated()), id: \.element) { idx, app in
                            if idx > 0 {
                                Rectangle().fill(VectraConnPalette.borderMuted).frame(height: 1)
                            }
                            VStack(alignment: .leading, spacing: 6) {
                                Text(app)
                                    .font(.system(size: 13, weight: .semibold))
                                    .foregroundStyle(VectraConnPalette.textStrong)
                                    .fixedSize(horizontal: false, vertical: true)
                                ForEach(groups[app] ?? []) { row in
                                    let outside = row.Route == "outside"
                                    HStack(alignment: .top, spacing: 8) {
                                        Image(systemName: outside ? "exclamationmark.triangle.fill" : "link")
                                            .font(.system(size: 11.5, weight: .semibold))
                                            .foregroundStyle(outside ? VectraConnPalette.warningLight : VectraConnPalette.tealLight)
                                            .padding(.top, 2)
                                        VStack(alignment: .leading, spacing: 2) {
                                            Text(row.routeTitle)
                                                .font(.system(size: 12, weight: .medium))
                                                .foregroundStyle(outside ? VectraConnPalette.warningLight : VectraConnPalette.text)
                                            Text(row.Domain.isEmpty ? "Домен пока неизвестен" : row.Domain)
                                                .font(.system(size: 11, design: .monospaced))
                                                .foregroundStyle(VectraConnPalette.textMuted)
                                        }.fixedSize(horizontal: false, vertical: true)
                                        Spacer(minLength: 4)
                                        Text("×\(row.Count)")
                                            .font(.system(size: 11, weight: .semibold, design: .monospaced)).monospacedDigit()
                                            .foregroundStyle(VectraConnPalette.textMuted)
                                            .padding(.horizontal, 6).padding(.vertical, 2)
                                            .background(VectraConnPalette.bgDeep, in: RoundedRectangle(cornerRadius: 4, style: .continuous))
                                            .fixedSize()
                                    }
                                    .padding(.horizontal, 8).padding(.vertical, 6)
                                    .background(VectraConnPalette.rowFill, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
                                }
                            }
                        }
                    }.padding(.vertical, 4).padding(.trailing, 12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }.scrollIndicators(.visible).frame(height: height)
            }
        }
    }
}

struct ConnectionsPanel: View {
    @ObservedObject var list: ConnectionList
    @ObservedObject var proxy: ProxyClient
    let height: CGFloat
    private let refreshTimer = Timer.publish(every: 5, on: .main, in: .common).autoconnect()
    var body: some View {
        let shape = RoundedRectangle(cornerRadius: 8, style: .continuous)
        VStack(alignment: .leading, spacing: 10) {
            VStack(alignment: .leading, spacing: 8) {
                if let report = list.result {
                    if list.failed {
                        Text("Не удалось обновить. Показан предыдущий список.")
                            .font(.system(size: 11.5))
                            .foregroundStyle(VectraConnPalette.warningLight)
                    }
                    ConnectionReport(report: report, height: height)
                    if !report.DNS {
                        Text("Часть адресов ИИ пока не удалось сверить.")
                            .font(.system(size: 11.5))
                            .foregroundStyle(VectraConnPalette.warningLight)
                    }
                    if !report.Registry && proxy.ready {
                        Text("Guard пока не передал домены соединений.")
                            .font(.system(size: 11.5))
                            .foregroundStyle(VectraConnPalette.textMuted)
                    }
                    Text("Прямой выход определяется по совпадению IP. Один IP могут использовать разные сайты.")
                        .font(.system(size: 11))
                        .foregroundStyle(VectraConnPalette.textMuted)
                        .fixedSize(horizontal: false, vertical: true)
                    if let time = list.updated {
                        Text("Обновлено в \(time, style: .time)")
                            .font(.system(size: 11, design: .monospaced))
                            .foregroundStyle(VectraConnPalette.textMuted)
                    }
                } else {
                    Text(list.failed ? "Не удалось получить список. Повторим автоматически." : "Ищем открытые соединения…")
                        .font(.system(size: 12))
                        .foregroundStyle(VectraConnPalette.textMuted)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .frame(height: height)
                }
            }
            .padding(12)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                LinearGradient(colors: [VectraConnPalette.surface, VectraConnPalette.bgApp], startPoint: .topLeading, endPoint: .bottomTrailing),
                in: shape
            )
            .overlay(shape.strokeBorder(VectraConnPalette.border, lineWidth: 1))
        }.onAppear { list.refresh(socket: proxy.activitySocket) }
        .onReceive(refreshTimer) { _ in
            list.refresh(socket: proxy.activitySocket)
        }
    }
}
