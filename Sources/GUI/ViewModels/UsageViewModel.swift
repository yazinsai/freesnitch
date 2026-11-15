import Foundation
import SwiftUI
import AppKit

/// The periods the Data Usage page offers, the way Screen Time offers them:
/// each has one natural bar width, so there is never a granularity to pick.
enum UsagePeriod: String, CaseIterable, Identifiable {
    case hour
    case day
    case week
    case month
    case year

    var id: String { rawValue }

    var shortLabel: String {
        switch self {
        case .hour: return "1H"
        case .day: return "24H"
        case .week: return "7D"
        case .month: return "30D"
        case .year: return "12M"
        }
    }

    var title: String {
        switch self {
        case .hour: return "Last hour"
        case .day: return "Last 24 hours"
        case .week: return "Last 7 days"
        case .month: return "Last 30 days"
        case .year: return "Last 12 months"
        }
    }

    /// For "Previous 7 days" and "Next 7 days".
    var spanName: String {
        switch self {
        case .hour: return "hour"
        case .day: return "24 hours"
        case .week: return "7 days"
        case .month: return "30 days"
        case .year: return "12 months"
        }
    }

    var bucket: UsageBucket {
        switch self {
        case .hour: return .minute
        case .day: return .hour
        case .week, .month: return .day
        case .year: return .month
        }
    }

    /// The bars on screen: minutes and hours roll with the clock, days and
    /// months are whole calendar ones ending today, so "7D" means this day
    /// and the six before it.
    func interval(offset: Int, now: Date, calendar: Calendar) -> DateInterval {
        let component = bucket.calendarComponent
        let current = calendar.dateInterval(of: component, for: now) ?? DateInterval(start: now, duration: 60)
        let count: Int
        switch self {
        case .hour: count = 60
        case .day: count = 24
        case .week: count = 7
        case .month: count = 30
        case .year: count = 12
        }
        let end = calendar.date(byAdding: component, value: -count * offset, to: current.end) ?? current.end
        let start = calendar.date(byAdding: component, value: -count, to: end) ?? end
        return DateInterval(start: start, end: max(start, end))
    }

    func bucketStarts(in interval: DateInterval, calendar: Calendar) -> [Date] {
        var starts: [Date] = []
        var cursor = interval.start
        while cursor < interval.end, starts.count < UsageLimits.maxBucketsPerQuery {
            starts.append(cursor)
            guard let next = calendar.date(byAdding: bucket.calendarComponent, value: 1, to: cursor), next > cursor else { break }
            cursor = next
        }
        return starts
    }

    /// What a bar is called in the hover card.
    func bucketLabel(_ start: Date, calendar: Calendar) -> String {
        switch self {
        case .hour:
            return start.formatted(date: .omitted, time: .shortened)
        case .day:
            let end = calendar.date(byAdding: .hour, value: 1, to: start) ?? start
            let formatter = DateIntervalFormatter()
            formatter.dateTemplate = "EEEjmm"
            return formatter.string(from: start, to: end)
        case .week, .month:
            return start.formatted(.dateTime.weekday(.wide).month(.abbreviated).day())
        case .year:
            return start.formatted(.dateTime.month(.wide).year())
        }
    }
}

/// Which of the two directions the page is about.
enum UsageMetric: String, CaseIterable, Identifiable {
    case total
    case download
    case upload

    var id: String { rawValue }

    var title: String {
        switch self {
        case .total: return "Total"
        case .download: return "Downloaded"
        case .upload: return "Uploaded"
        }
    }

    var symbol: String {
        switch self {
        case .total: return "arrow.up.arrow.down"
        case .download: return "arrow.down"
        case .upload: return "arrow.up"
        }
    }

    func value(bytesIn: Int64, bytesOut: Int64) -> Int64 {
        switch self {
        case .total: return bytesIn &+ bytesOut
        case .download: return bytesIn
        case .upload: return bytesOut
        }
    }
}

/// One line of the app table.
struct UsageRow: Identifiable, Hashable {
    let id: String
    let name: String
    let bundleId: String?
    let path: String?
    let kind: UsageAppKind
    let bytesIn: Int64
    let bytesOut: Int64
    /// Of the metric's total, 0...1.
    let share: Double
    /// Of the largest row, 0...1, for the bar.
    let relative: Double
    let isFolded: Bool

    var total: Int64 { bytesIn &+ bytesOut }
    /// Sortable without optionals.
    var sortName: String { name.lowercased() }
}

/// An app with a colour of its own in the charts. Past the first few, apps
/// share the grey "Other" series.
struct UsageSeries: Identifiable, Hashable {
    static let otherID = "\u{1F}other"

    let id: String
    let name: String
    let color: Color
    let value: Int64
    let share: Double
    let isOther: Bool
}

struct UsageBar: Identifiable, Hashable {
    var id: String { "\(start.timeIntervalSinceReferenceDate)\u{1F}\(seriesID)" }
    let start: Date
    let seriesID: String
    let value: Int64
}

/// Everything the page draws, worked out once per report, metric and
/// selection rather than inside every view body.
struct UsageDisplay {
    var totalIn: Int64 = 0
    var totalOut: Int64 = 0
    var appCount = 0
    var rows: [UsageRow] = []
    var series: [UsageSeries] = []
    var bars: [UsageBar] = []
    /// Per bucket, the series in drawing order with their values.
    var buckets: [Date: [(seriesID: String, value: Int64)]] = [:]
    var peak: (start: Date, value: Int64)?
    var tunnels: [UsageAppTotal] = []

    func total(for metric: UsageMetric) -> Int64 {
        metric.value(bytesIn: totalIn, bytesOut: totalOut)
    }

    func series(_ id: String) -> UsageSeries? { series.first { $0.id == id } }
}

/// Colours that are not the two the app reserves for direction: blue is sent
/// and pink is received everywhere else in FreeSnitch (#68), so an app drawn
/// in either would read as a direction.
enum UsagePalette {
    static let colors: [Color] = [
        Color(nsColor: .systemOrange),
        Color(nsColor: .systemGreen),
        Color(nsColor: .systemPurple),
        Color(nsColor: .systemTeal),
        Color(nsColor: .systemYellow),
        Color(nsColor: .systemIndigo),
        Color(nsColor: .systemBrown)
    ]
    static let other = Color(nsColor: .systemGray)
    static let selectedOutsideTop = Color.accentColor
}

@MainActor
final class UsageViewModel: ObservableObject {
    /// Apps with a colour of their own. Seven plus "Other" is as many as a
    /// pie can carry and still be read.
    static let namedSeriesCount = UsagePalette.colors.count

    private static let periodKey = "FreeSnitch.Usage.Period"
    @Published var period: UsagePeriod = .day {
        didSet {
            guard period != oldValue else { return }
            UserDefaults.standard.set(period.rawValue, forKey: Self.periodKey)
            offset = 0
            reload()
        }
    }
    /// 0 is the period ending now, 1 the one before it.
    @Published private(set) var offset = 0
    @Published var metric: UsageMetric = .total {
        didSet { if metric != oldValue { recompute() } }
    }
    @Published var selectedKey: String? {
        didSet { if selectedKey != oldValue { recompute() } }
    }
    @Published private(set) var report: UsageReport?
    @Published private(set) var display = UsageDisplay()
    @Published private(set) var interval: DateInterval
    @Published private(set) var isLoading = false
    @Published private(set) var errorMessage: String?
    @Published var confirmingPurge = false

    private weak var state: AppState?
    private var requestToken = 0
    private var refreshTask: Task<Void, Never>?
    private var icons: [String: NSImage?] = [:]
    /// Each app keeps its colour while the page is open, so switching from
    /// 24H to 7D, or from Total to Uploaded, does not repaint Photos from
    /// purple to green because it moved up a place.
    private var colorSlots: [String: Int] = [:]
    let calendar = Calendar.current

    init() {
        let initial = UsagePeriod(rawValue: UserDefaults.standard.string(forKey: Self.periodKey) ?? "") ?? .day
        period = initial
        interval = initial.interval(offset: 0, now: Date(), calendar: .current)
    }

    var recordingEnabled: Bool { report?.recordingEnabled ?? true }
    var isLive: Bool { offset == 0 }

    // MARK: Lifecycle

    func appear(_ state: AppState) {
        self.state = state
        reload()
        refreshTask?.cancel()
        refreshTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let seconds = self?.refreshSeconds else { return }
                try? await Task.sleep(nanoseconds: UInt64(seconds) * 1_000_000_000)
                guard !Task.isCancelled, let self else { return }
                // A past period does not change; only the live one is re-read.
                if self.isLive, !self.isLoading { self.reload(quietly: true) }
            }
        }
    }

    func disappear() {
        refreshTask?.cancel()
        refreshTask = nil
    }

    /// Often enough that the newest bar visibly fills, rarely enough that the
    /// helper is not asked for a year of days every few seconds.
    private var refreshSeconds: Int {
        switch period {
        case .hour: return 10
        case .day: return 30
        case .week, .month, .year: return 60
        }
    }

    // MARK: Navigation

    /// How far back this period's detail is kept, and whether anything was
    /// recorded before the earlier period ends.
    var canGoBack: Bool {
        let previous = period.interval(offset: offset + 1, now: Date(), calendar: calendar)
        guard let since = report?.measuringSince else { return false }
        let retained = Date().addingTimeInterval(-period.bucket.retention)
        return previous.end > max(since, retained)
    }

    var canGoForward: Bool { offset > 0 }

    func goBack() {
        guard canGoBack else { return }
        offset += 1
        reload()
    }

    func goForward() {
        guard canGoForward else { return }
        offset -= 1
        reload()
    }

    func goToNow() {
        guard offset != 0 else { return }
        offset = 0
        reload()
    }

    var periodLabel: String {
        if offset == 0 {
            switch period {
            case .hour, .day: return period.title
            case .week, .month, .year: break
            }
        }
        let formatter = DateIntervalFormatter()
        switch period {
        case .hour: formatter.dateTemplate = "MMMdjmm"
        case .day: formatter.dateTemplate = "MMMdj"
        case .week, .month: formatter.dateTemplate = "MMMd"
        case .year: formatter.dateTemplate = "MMMyyyy"
        }
        // The interval ends at the first instant of the next bucket; the
        // label ends on the last day that is part of it.
        let end: Date
        switch period {
        case .hour, .day: end = interval.end
        case .week, .month, .year: end = interval.end.addingTimeInterval(-1)
        }
        return formatter.string(from: interval.start, to: end)
    }

    /// A partial period: measuring began after its first bar.
    var measuringNote: String? {
        guard let since = report?.measuringSince, since > interval.start, since < interval.end else { return nil }
        let sameDay = calendar.isDateInToday(since)
        let text = sameDay
            ? since.formatted(date: .omitted, time: .shortened)
            : since.formatted(.dateTime.month(.abbreviated).day().hour().minute())
        return "Measured since \(text)"
    }

    // MARK: Loading

    func reload(quietly: Bool = false) {
        let now = Date()
        let interval = period.interval(offset: offset, now: now, calendar: calendar)
        self.interval = interval
        requestToken += 1
        let token = requestToken
        if !quietly { isLoading = true }
        if UsageDemoData.isEnabled {
            apply(UsageDemoData.report(period: period, interval: interval, now: now, calendar: calendar), token: token)
            return
        }
        guard let helper = state?.helper else {
            isLoading = false
            return
        }
        let query = UsageQuery(since: interval.start, until: interval.end, bucket: period.bucket)
        helper.usageReport(query) { [weak self] report, error in
            guard let self, token == self.requestToken else { return }
            if let report {
                self.apply(report, token: token)
            } else {
                self.isLoading = false
                self.errorMessage = error ?? "Data usage could not be read."
            }
        }
    }

    private func apply(_ report: UsageReport, token: Int) {
        guard token == requestToken else { return }
        isLoading = false
        errorMessage = nil
        self.report = report
        if let selectedKey, !report.apps.contains(where: { $0.appKey == selectedKey }),
           !(selectedKey == UsageSeries.otherID && report.other != nil) {
            self.selectedKey = nil
        }
        recompute()
    }

    func setRecording(_ enabled: Bool) {
        if UsageDemoData.isEnabled { return }
        state?.helper.setUsageRecordingEnabled(enabled) { [weak self] ok, message in
            guard let self else { return }
            if !ok { self.errorMessage = message ?? "Recording could not be changed." }
            self.reload(quietly: true)
        }
    }

    func purge() {
        if UsageDemoData.isEnabled { return }
        state?.helper.purgeUsage { [weak self] ok, message in
            guard let self else { return }
            if !ok { self.errorMessage = message ?? "The usage history could not be deleted." }
            self.selectedKey = nil
            self.offset = 0
            self.reload()
        }
    }

    func toggleSelection(_ key: String?) {
        selectedKey = (key == selectedKey) ? nil : key
    }

    func icon(for row: UsageRow) -> NSImage? {
        if let cached = icons[row.id] { return cached }
        let icon = row.isFolded ? nil : AppIcon.resolve(bundleId: row.bundleId, path: row.path, name: row.name)
        icons[row.id] = icon
        return icon
    }

    // MARK: Folding the report into what is drawn

    private func recompute() {
        guard let report else {
            display = UsageDisplay()
            return
        }
        display = Self.display(for: report, metric: metric, selectedKey: selectedKey, colorSlots: &colorSlots)
    }

    static func display(for report: UsageReport, metric: UsageMetric, selectedKey: String?,
                        colorSlots: inout [String: Int]) -> UsageDisplay {
        var result = UsageDisplay()
        let counted = report.apps.enumerated().filter { $0.element.kind != .tunnel }
        result.tunnels = report.apps.filter { $0.kind == .tunnel && $0.total > 0 }
        result.totalIn = counted.reduce(0) { $0 &+ $1.element.bytesIn } &+ (report.other?.bytesIn ?? 0)
        result.totalOut = counted.reduce(0) { $0 &+ $1.element.bytesOut } &+ (report.other?.bytesOut ?? 0)
        result.appCount = counted.count + report.otherAppCount

        let metricTotal = metric.value(bytesIn: result.totalIn, bytesOut: result.totalOut)
        func share(_ value: Int64) -> Double { metricTotal > 0 ? Double(value) / Double(metricTotal) : 0 }

        // Rows: every counted app, plus the folded tail as one row.
        var rows = counted.map { _, app in
            UsageRow(id: app.appKey, name: app.displayName, bundleId: app.bundleId, path: app.path,
                     kind: app.kind, bytesIn: app.bytesIn, bytesOut: app.bytesOut,
                     share: share(metric.value(bytesIn: app.bytesIn, bytesOut: app.bytesOut)),
                     relative: 0, isFolded: false)
        }
        if let other = report.other {
            rows.append(UsageRow(id: UsageSeries.otherID, name: "\(report.otherAppCount) more apps", bundleId: nil, path: nil,
                                 kind: .process, bytesIn: other.bytesIn, bytesOut: other.bytesOut,
                                 share: share(metric.value(bytesIn: other.bytesIn, bytesOut: other.bytesOut)),
                                 relative: 0, isFolded: true))
        }
        rows.sort { metric.value(bytesIn: $0.bytesIn, bytesOut: $0.bytesOut) > metric.value(bytesIn: $1.bytesIn, bytesOut: $1.bytesOut) }
        let largest = rows.map { metric.value(bytesIn: $0.bytesIn, bytesOut: $0.bytesOut) }.max() ?? 0
        result.rows = rows.map { row in
            let value = metric.value(bytesIn: row.bytesIn, bytesOut: row.bytesOut)
            return UsageRow(id: row.id, name: row.name, bundleId: row.bundleId, path: row.path, kind: row.kind,
                            bytesIn: row.bytesIn, bytesOut: row.bytesOut, share: row.share,
                            relative: largest > 0 ? Double(value) / Double(largest) : 0, isFolded: row.isFolded)
        }

        // Series: the largest apps for this metric get a colour each. A
        // selected app further down gets one too, so selecting it can show it.
        let ranked = result.rows.filter { !$0.isFolded && metric.value(bytesIn: $0.bytesIn, bytesOut: $0.bytesOut) > 0 }
        var named = Array(ranked.prefix(namedSeriesCount))
        let needsOther = ranked.count > namedSeriesCount || report.other != nil
        var extra: UsageRow?
        if let selectedKey, !named.contains(where: { $0.id == selectedKey }),
           let row = ranked.first(where: { $0.id == selectedKey }) {
            extra = row
            named.append(row)
        }
        let slots = assignColors(to: named.filter { $0.id != extra?.id }.map(\.id), keeping: &colorSlots)
        var series: [UsageSeries] = named.map { row in
            let value = metric.value(bytesIn: row.bytesIn, bytesOut: row.bytesOut)
            let color = slots[row.id].map { UsagePalette.colors[$0] } ?? UsagePalette.selectedOutsideTop
            return UsageSeries(id: row.id, name: row.name, color: color, value: value, share: share(value), isOther: false)
        }
        let namedIDs = Set(series.map(\.id))
        if needsOther {
            let rest = result.rows.filter { !namedIDs.contains($0.id) }
                .reduce(Int64(0)) { $0 &+ metric.value(bytesIn: $1.bytesIn, bytesOut: $1.bytesOut) }
            if rest > 0 {
                series.append(UsageSeries(id: UsageSeries.otherID, name: "Other", color: UsagePalette.other,
                                          value: rest, share: share(rest), isOther: true))
            }
        }
        result.series = series

        // Bars: the report's points, mapped onto the series.
        var keyForIndex: [Int: String] = [:]
        for (index, app) in report.apps.enumerated() where app.kind != .tunnel { keyForIndex[index] = app.appKey }
        let order = Dictionary(uniqueKeysWithValues: series.enumerated().map { ($0.element.id, $0.offset) })
        var sums: [Date: [String: Int64]] = [:]
        for point in report.points {
            let value = metric.value(bytesIn: point.bytesIn, bytesOut: point.bytesOut)
            guard value > 0 else { continue }
            let key = point.app == UsagePoint.otherIndex ? UsageSeries.otherID : keyForIndex[point.app]
            guard let key else { continue }
            let seriesID = namedIDs.contains(key) ? key : UsageSeries.otherID
            sums[point.bucketStart, default: [:]][seriesID, default: 0] &+= value
        }
        var bars: [UsageBar] = []
        var peak: (Date, Int64)?
        for (start, values) in sums {
            let ordered = values.sorted { (order[$0.key] ?? .max) < (order[$1.key] ?? .max) }
            result.buckets[start] = ordered.map { ($0.key, $0.value) }
            bars.append(contentsOf: ordered.map { UsageBar(start: start, seriesID: $0.key, value: $0.value) })
            let total = values.values.reduce(0, &+)
            if total > (peak?.1 ?? 0) { peak = (start, total) }
        }
        result.bars = bars.sorted {
            ($0.start, order[$0.seriesID] ?? .max) < ($1.start, order[$1.seriesID] ?? .max)
        }
        result.peak = peak.map { (start: $0.0, value: $0.1) }
        return result
    }

    /// An app that had a colour keeps it unless another app on screen
    /// already holds it; the rest take the free ones in order.
    static func assignColors(to keys: [String], keeping slots: inout [String: Int]) -> [String: Int] {
        var assigned: [String: Int] = [:]
        var used = Set<Int>()
        for key in keys {
            if let slot = slots[key], slot < UsagePalette.colors.count, !used.contains(slot) {
                assigned[key] = slot
                used.insert(slot)
            }
        }
        for key in keys where assigned[key] == nil {
            guard let free = UsagePalette.colors.indices.first(where: { !used.contains($0) }) else { break }
            assigned[key] = free
            used.insert(free)
        }
        if slots.count > 64 { slots = [:] }
        slots.merge(assigned) { _, new in new }
        return assigned
    }
}
