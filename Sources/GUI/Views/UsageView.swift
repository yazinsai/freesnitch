import SwiftUI
import AppKit

/// Data Usage: how much each app downloaded and uploaded, over a period.
///
/// One question per row, top to bottom: how much in total (the three
/// tiles, which also pick the direction the rest of the page shows), when
/// (the bars), who (the donut), and the exact numbers (the table). Selecting
/// an app anywhere, a row, a slice or a bar, picks it out everywhere else.
struct UsageView: View {
    @EnvironmentObject var state: AppState
    @StateObject private var model = UsageViewModel()
    @ObservedObject var systemExtension: SystemExtensionManager
    @State private var showingAbout = false
    @State private var sortOrder = [KeyPathComparator(\UsageRow.total, order: .reverse)]

    var body: some View {
        VStack(spacing: 0) {
            toolbar
            Divider()
            HelperBanner(systemExtension: systemExtension)
            notices
            content
        }
        .onAppear { model.appear(state) }
        .onDisappear { model.disappear() }
        .onChange(of: model.metric) { metric in
            sortOrder = [Self.comparator(for: metric)]
        }
        .alert("Delete all data usage history?", isPresented: $model.confirmingPurge) {
            Button("Cancel", role: .cancel) {}
            Button("Delete History", role: .destructive) { model.purge() }
        } message: {
            Text("This removes every recorded byte count for every app. Insights history is not affected. It cannot be undone.")
        }
    }

    // MARK: Toolbar

    private var toolbar: some View {
        HStack(spacing: 10) {
            Picker("Period", selection: $model.period) {
                ForEach(UsagePeriod.allCases) { period in
                    Text(period.shortLabel).tag(period)
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .fixedSize()
            .help(model.period.title)

            navigation

            Spacer(minLength: 12)

            if model.isLoading {
                ProgressView().controlSize(.small)
            }

            Button {
                showingAbout = true
            } label: {
                Image(systemName: "info.circle")
            }
            .buttonStyle(.borderless)
            .help("How data usage is measured")
            .accessibilityLabel("How data usage is measured")
            .popover(isPresented: $showingAbout, arrowEdge: .bottom) { about }

            Menu {
                Toggle("Record Data Usage", isOn: Binding(get: { model.recordingEnabled },
                                                          set: { model.setRecording($0) }))
                Divider()
                Button("Delete Usage History\u{2026}", role: .destructive) { model.confirmingPurge = true }
            } label: {
                Image(systemName: "ellipsis.circle")
            }
            .menuStyle(.borderlessButton)
            .menuIndicator(.hidden)
            .fixedSize()
            .help("Recording and history")
            .accessibilityLabel("Recording and history")
        }
        .padding(.horizontal, 12).padding(.vertical, 8)
        .background(.bar)
    }

    private var navigation: some View {
        HStack(spacing: 2) {
            Button {
                model.goBack()
            } label: {
                Image(systemName: "chevron.left").frame(width: 16)
            }
            .disabled(!model.canGoBack)
            .keyboardShortcut("[", modifiers: .command)
            .help("Previous \(model.period.spanName)")
            .accessibilityLabel("Previous \(model.period.spanName)")

            Text(model.periodLabel)
                .font(.callout.weight(.medium))
                .monospacedDigit()
                .lineLimit(1)
                .frame(minWidth: 130)
                .padding(.horizontal, 4)

            Button {
                model.goForward()
            } label: {
                Image(systemName: "chevron.right").frame(width: 16)
            }
            .disabled(!model.canGoForward)
            .keyboardShortcut("]", modifiers: .command)
            .help("Next \(model.period.spanName)")
            .accessibilityLabel("Next \(model.period.spanName)")

            if !model.isLive {
                Button("Now") { model.goToNow() }
                    .controlSize(.small)
                    .padding(.leading, 6)
                    .help("Back to the \(model.period.title.lowercased())")
            }
        }
        .buttonStyle(.borderless)
    }

    private var about: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("How data usage is measured").font(.headline)
            aboutItem("gauge.with.dots.needle.33percent",
                      "Every five seconds, FreeSnitch reads how many bytes each process sent and received over Wi-Fi, Ethernet and the other interfaces that leave this Mac. Traffic between apps on this Mac is not data usage and is not counted.")
            aboutItem("square.stack.3d.up",
                      "Helpers count as their app. A browser's helper processes and Safari's networking service show up as the browser.")
            aboutItem("lock.shield",
                      "With a VPN on, each byte is counted once, against the app that sent it. The VPN's own tunnel carries the same bytes again, so it is listed under the table and left out of the totals.")
            aboutItem("clock.arrow.circlepath",
                      "Minute detail is kept for 2 days, hours for 45 days and days for 400 days. The history stays on this Mac and is never sent anywhere.")
        }
        .font(.callout)
        .frame(width: 360, alignment: .leading)
        .fixedSize(horizontal: false, vertical: true)
        .padding(16)
    }

    private func aboutItem(_ symbol: String, _ text: String) -> some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: symbol)
                .foregroundStyle(.secondary)
                .frame(width: 18)
            Text(text)
                .foregroundStyle(.primary)
                .fixedSize(horizontal: false, vertical: true)
        }
    }

    // MARK: Notices

    @ViewBuilder private var notices: some View {
        let paused = model.report != nil && !model.recordingEnabled
        if paused || model.errorMessage != nil {
            VStack(spacing: 8) {
                if paused {
                    NoticeCard(title: "Data usage is not being recorded.",
                               detail: "History recorded before you paused is still here.",
                               icon: "pause.circle",
                               tint: .orange,
                               actionTitle: "Record",
                               action: { model.setRecording(true) })
                }
                if let error = model.errorMessage {
                    NoticeCard(title: error, icon: "exclamationmark.triangle", tint: .red,
                               actionTitle: "Try Again", action: { model.reload() })
                }
            }
            .padding(.horizontal, 12)
            .padding(.top, 10)
        }
    }

    // MARK: Content

    @ViewBuilder private var content: some View {
        if model.report == nil {
            VStack(spacing: 10) {
                if model.isLoading || model.errorMessage == nil {
                    ProgressView()
                    Text("Reading data usage\u{2026}").foregroundStyle(.secondary)
                } else {
                    Image(systemName: "chart.pie")
                        .font(.system(size: 36, weight: .light))
                        .foregroundStyle(.tertiary)
                    Text("Data usage is not available.")
                        .foregroundStyle(.secondary)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        } else {
            GeometryReader { geometry in
                let layout = Layout(size: geometry.size)
                VStack(spacing: 12) {
                    tiles
                    HStack(alignment: .top, spacing: 12) {
                        chartPanel(compact: layout.compact)
                        sharePanel(layout)
                    }
                    .frame(height: layout.chartHeight)
                    tablePanel
                }
                .padding(12)
            }
        }
    }

    /// The charts give up height before the table does, and the donut gives
    /// up width before the bars do, so the smallest window still shows a
    /// readable chart and several rows of numbers.
    private struct Layout {
        let chartHeight: CGFloat
        let compact: Bool
        let shareWidth: CGFloat
        let donutSide: CGFloat
        let legendRows: Int

        init(size: CGSize) {
            // Tiles, padding and the gaps between the three rows.
            let available = size.height - 24 - 70 - 24
            chartHeight = min(320, max(170, available * 0.46))
            compact = size.width < 1000
            shareWidth = compact ? 292 : 360
            donutSide = min(compact ? 118 : 150, chartHeight - 70)
            // The panel's padding and title, then one row per 21 points.
            legendRows = max(3, Int((chartHeight - 24 - 28) / 21))
        }
    }

    // MARK: Tiles

    private var tiles: some View {
        HStack(spacing: 12) {
            ForEach(UsageMetric.allCases) { metric in
                tile(metric)
            }
        }
    }

    private func tile(_ metric: UsageMetric) -> some View {
        let selected = model.metric == metric
        let value = model.display.total(for: metric)
        return Button {
            model.metric = metric
        } label: {
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 5) {
                    Image(systemName: metric.symbol)
                        .font(.caption.weight(.bold))
                        .foregroundStyle(Self.tint(metric))
                    Text(metric.title)
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                }
                Text(PSFormat.bytes(value))
                    .font(.title2.weight(.semibold))
                    .monospacedDigit()
                    .lineLimit(1)
                    .minimumScaleFactor(0.7)
                Text(tileDetail(metric))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.horizontal, 12)
            .padding(.vertical, 9)
            .background(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(selected ? Color.accentColor.opacity(0.12) : Color(nsColor: .controlBackgroundColor))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .strokeBorder(selected ? Color.accentColor.opacity(0.7) : Color(nsColor: .separatorColor),
                                  lineWidth: selected ? 1.5 : 0.5)
            )
            .contentShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
        }
        .buttonStyle(.plain)
        .help(selected ? "The charts and the table show \(metric.title.lowercased()) data."
                       : "Show \(metric.title.lowercased()) data in the charts and the table.")
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private func tileDetail(_ metric: UsageMetric) -> String {
        let display = model.display
        switch metric {
        case .total:
            let apps = display.appCount
            return apps == 1 ? "1 app" : "\(apps) apps"
        case .download, .upload:
            let total = display.total(for: .total)
            guard total > 0 else { return "None" }
            let share = Double(display.total(for: metric)) / Double(total)
            return "\(UsageDonut.percent(share)) of the total"
        }
    }

    static func tint(_ metric: UsageMetric) -> Color {
        switch metric {
        case .total: return .secondary
        case .download: return TrafficColor.received
        case .upload: return TrafficColor.sent
        }
    }

    // MARK: Chart

    private func chartPanel(compact: Bool) -> some View {
        PSPanel {
            VStack(alignment: .leading, spacing: 8) {
                HStack(alignment: .firstTextBaseline) {
                    Text("\(model.metric.title) over time").font(.headline)
                    Spacer(minLength: 8)
                    if let note = model.measuringNote {
                        Text(note).font(.caption).foregroundStyle(.secondary)
                    } else if let peak = model.display.peak {
                        Text("Busiest: \(model.period.bucketLabel(peak.start, calendar: model.calendar)), \(PSFormat.bytes(peak.value))")
                            .font(.caption).foregroundStyle(.secondary).lineLimit(1)
                            .truncationMode(.head)
                    }
                }
                UsageTimeChart(display: model.display,
                               period: model.period,
                               interval: model.interval,
                               metric: model.metric,
                               selectedKey: model.selectedKey,
                               calendar: model.calendar,
                               compact: compact,
                               onSelect: { model.toggleSelection($0) })
                    .overlay {
                        if model.display.bars.isEmpty && !model.isLoading {
                            emptyChartMessage
                        }
                    }
            }
            .padding(12)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        }
    }

    private var emptyChartMessage: some View {
        VStack(spacing: 4) {
            Text(model.recordingEnabled ? "No data used in this period." : "Nothing recorded in this period.")
                .font(.callout.weight(.medium))
            if model.report?.measuringSince == nil {
                Text("Usage appears here as apps use the network.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(10)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
    }

    // MARK: Share

    private func sharePanel(_ layout: Layout) -> some View {
        PSPanel {
            VStack(alignment: .leading, spacing: 8) {
                Text("By app").font(.headline)
                HStack(alignment: .center, spacing: layout.compact ? 10 : 14) {
                    UsageDonut(series: model.display.series,
                               total: model.display.total(for: model.metric),
                               metric: model.metric,
                               selectedKey: model.selectedKey,
                               onSelect: { model.toggleSelection($0) })
                        .frame(width: layout.donutSide, height: layout.donutSide)
                    legend(maxRows: layout.legendRows)
                }
                .frame(maxHeight: .infinity)
            }
            .padding(12)
        }
        .frame(width: layout.shareWidth)
    }

    /// When the window is too short for every row, the last row says how
    /// many are left out. Hovering the donut still names each slice.
    private func legend(maxRows: Int) -> some View {
        let all = model.display.series
        let shown = all.count > maxRows ? Array(all.prefix(maxRows - 1)) : all
        let hidden = all.count - shown.count
        return VStack(alignment: .leading, spacing: 2) {
            if all.isEmpty {
                Text("No apps yet")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            ForEach(shown) { series in
                Button {
                    model.toggleSelection(series.id)
                } label: {
                    HStack(spacing: 6) {
                        RoundedRectangle(cornerRadius: 2, style: .continuous)
                            .fill(series.color)
                            .frame(width: 9, height: 9)
                        Text(series.name)
                            .font(.caption)
                            .lineLimit(1)
                            .truncationMode(.tail)
                        Spacer(minLength: 6)
                        Text(UsageDonut.percent(series.share))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .monospacedDigit()
                    }
                    .padding(.horizontal, 5)
                    .padding(.vertical, 2)
                    .background(
                        RoundedRectangle(cornerRadius: 4, style: .continuous)
                            .fill(model.selectedKey == series.id ? Color.accentColor.opacity(0.15) : .clear)
                    )
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .opacity(model.selectedKey == nil || model.selectedKey == series.id ? 1 : 0.55)
                .help("\(series.name): \(PSFormat.bytes(series.value))")
            }
            if hidden > 0 {
                Text("\(hidden) more")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 5)
                    .padding(.vertical, 2)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    // MARK: Table

    private var sortedRows: [UsageRow] {
        model.display.rows.sorted(using: sortOrder)
    }

    private var tablePanel: some View {
        PSPanel {
            VStack(spacing: 0) {
                Table(sortedRows, selection: tableSelection, sortOrder: $sortOrder) {
                    TableColumn("App", value: \.sortName) { row in
                        appCell(row)
                    }
                    // Ideal widths that add up to less than the narrowest
                    // window's table, so no column starts off the edge. The
                    // columns grow from here with the window.
                    .width(min: 140, ideal: 190)
                    TableColumn("Share", value: \.share) { row in
                        ShareBar(relative: row.relative, share: row.share, color: barColor(row))
                    }
                    .width(min: 80, ideal: 110)
                    TableColumn("Downloaded", value: \.bytesIn) { row in
                        bytesCell(row.bytesIn, emphasised: model.metric == .download)
                    }
                    .width(min: 72, ideal: 88)
                    TableColumn("Uploaded", value: \.bytesOut) { row in
                        bytesCell(row.bytesOut, emphasised: model.metric == .upload)
                    }
                    .width(min: 72, ideal: 88)
                    TableColumn("Total", value: \.total) { row in
                        bytesCell(row.total, emphasised: model.metric == .total)
                    }
                    .width(min: 72, ideal: 88)
                }
                .tableStyle(.inset(alternatesRowBackgrounds: false))
                .background(TableColumnGuard())
                .contextMenu(forSelectionType: UsageRow.ID.self) { ids in
                    if let id = ids.first, let row = model.display.rows.first(where: { $0.id == id }), !row.isFolded {
                        CopyMenuItem(title: "Copy App Name", value: row.name)
                        CopyMenuItem(title: "Copy Bundle ID", value: row.bundleId)
                        if RowActions.canReveal(path: row.path) {
                            Button("Reveal in Finder") { RowActions.revealInFinder(path: row.path) }
                        }
                    }
                }
                .overlay {
                    if model.display.rows.isEmpty && !model.isLoading {
                        Text("Apps that use the network in this period are listed here.")
                            .font(.callout)
                            .foregroundStyle(.secondary)
                    }
                }
                if !model.display.tunnels.isEmpty {
                    Divider()
                    tunnelFooter
                }
            }
        }
    }

    private var tableSelection: Binding<String?> {
        Binding(get: { model.selectedKey },
                set: { model.selectedKey = $0 })
    }

    private func appCell(_ row: UsageRow) -> some View {
        HStack(spacing: 7) {
            if let icon = model.icon(for: row) {
                Image(nsImage: icon).resizable().frame(width: 18, height: 18)
            } else {
                Image(systemName: row.isFolded ? "ellipsis.circle" : row.kind == .process ? "terminal" : "app.dashed")
                    .foregroundStyle(.secondary)
                    .frame(width: 18, height: 18)
            }
            Text(row.name)
                .lineLimit(1)
                .truncationMode(.middle)
                .help(row.path ?? row.name)
        }
    }

    private func bytesCell(_ bytes: Int64, emphasised: Bool) -> some View {
        Text(PSFormat.bytes(bytes))
            .monospacedDigit()
            .foregroundStyle(emphasised ? .primary : .secondary)
            .frame(maxWidth: .infinity, alignment: .trailing)
    }

    private func barColor(_ row: UsageRow) -> Color {
        model.display.series(row.id)?.color ?? UsagePalette.other
    }

    private var tunnelFooter: some View {
        let tunnels = model.display.tunnels
        let bytes = tunnels.reduce(Int64(0)) { $0 &+ model.metric.value(bytesIn: $1.bytesIn, bytesOut: $1.bytesOut) }
        let names = ListFormatter.localizedString(byJoining: tunnels.prefix(3).map(\.displayName))
        return HStack(spacing: 8) {
            Image(systemName: "lock.shield")
                .foregroundStyle(.secondary)
            Text("\(names) carried \(PSFormat.bytes(bytes)) of this traffic through a VPN. It is left out of the totals, so nothing is counted twice.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(2)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 7)
        .help("A VPN moves every byte twice: once for the app that sent it, and again inside the encrypted tunnel. Only the app's bytes are counted.")
    }

    private static func comparator(for metric: UsageMetric) -> KeyPathComparator<UsageRow> {
        switch metric {
        case .total: return KeyPathComparator(\UsageRow.total, order: .reverse)
        case .download: return KeyPathComparator(\UsageRow.bytesIn, order: .reverse)
        case .upload: return KeyPathComparator(\UsageRow.bytesOut, order: .reverse)
        }
    }
}

/// A row's share, as a bar against the largest row and as a percentage.
private struct ShareBar: View {
    let relative: Double
    let share: Double
    let color: Color

    var body: some View {
        HStack(spacing: 6) {
            GeometryReader { geometry in
                ZStack(alignment: .leading) {
                    Capsule().fill(Color(nsColor: .quaternaryLabelColor).opacity(0.5))
                    Capsule().fill(color)
                        .frame(width: max(relative > 0 ? 3 : 0, geometry.size.width * relative))
                }
            }
            .frame(height: 6)
            Text(UsageDonut.percent(share))
                .font(.caption)
                .foregroundStyle(.secondary)
                .monospacedDigit()
                .frame(width: 34, alignment: .trailing)
        }
    }
}
