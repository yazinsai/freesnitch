import SwiftUI
import Charts

// MARK: - Over time

/// Stacked bars, one per minute, hour, day or month, one colour per app.
///
/// Hovering a bar says what it was made of; clicking a coloured segment
/// selects that app everywhere on the page, and clicking it again, or the
/// background, clears it.
struct UsageTimeChart: View {
    let display: UsageDisplay
    let period: UsagePeriod
    let interval: DateInterval
    let metric: UsageMetric
    let selectedKey: String?
    let calendar: Calendar
    /// Fewer axis labels, for a narrow window.
    var compact = false
    let onSelect: (String?) -> Void

    @State private var hoveredBucket: Date?
    @State private var hoverLocation: CGPoint = .zero

    var body: some View {
        Chart {
            if let hoveredBucket, let end = bucketEnd(hoveredBucket) {
                RectangleMark(xStart: .value("Start", hoveredBucket), xEnd: .value("End", end))
                    .foregroundStyle(Color.primary.opacity(0.07))
            }
            ForEach(display.bars) { bar in
                BarMark(x: .value("Time", bar.start, unit: period.bucket.calendarComponent),
                        y: .value("Bytes", Double(bar.value)))
                    .foregroundStyle(color(bar.seriesID))
                    .opacity(isDimmed(bar.seriesID) ? 0.22 : 1)
            }
        }
        .chartXScale(domain: interval.start...interval.end)
        .chartYAxis {
            AxisMarks(position: .leading, values: .automatic(desiredCount: 4)) { value in
                AxisGridLine()
                AxisValueLabel {
                    if let bytes = value.as(Double.self) {
                        Text(bytes <= 0 ? "0" : PSFormat.bytes(Int64(bytes)))
                    }
                }
            }
        }
        .chartXAxis { xAxis }
        .chartOverlay { proxy in
            GeometryReader { geometry in
                Rectangle()
                    .fill(Color.clear)
                    .contentShape(Rectangle())
                    .onContinuousHover { phase in
                        switch phase {
                        case .active(let location):
                            hoverLocation = location
                            hoveredBucket = bucket(at: location, proxy: proxy, geometry: geometry)
                        case .ended:
                            hoveredBucket = nil
                        }
                    }
                    .gesture(SpatialTapGesture().onEnded { tap in
                        onSelect(series(at: tap.location, proxy: proxy, geometry: geometry))
                    })
                if let hoveredBucket {
                    let rows = min(Self.hoverRows, display.buckets[hoveredBucket]?.count ?? 0)
                    hoverCard(for: hoveredBucket)
                        .offset(cardOffset(size: CGSize(width: Self.cardWidth, height: Self.cardHeight(rows: rows)),
                                           in: geometry.size))
                        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
                        .allowsHitTesting(false)
                }
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Data used over time")
        .accessibilityValue(accessibilitySummary)
    }

    // MARK: Axes

    private var xAxis: some AxisContent {
        let (component, count, format) = axisStride
        return AxisMarks(values: .stride(by: component, count: count)) { _ in
            AxisGridLine()
            AxisTick()
            AxisValueLabel(format: format, centered: centeredLabels)
        }
    }

    private var axisStride: (Calendar.Component, Int, Date.FormatStyle) {
        switch period {
        case .hour: return (.minute, compact ? 15 : 10, .dateTime.hour().minute())
        case .day: return (.hour, compact ? 6 : 4, .dateTime.hour())
        case .week: return (.day, 1, .dateTime.weekday(.abbreviated))
        case .month: return (.day, compact ? 10 : 5, .dateTime.month(.abbreviated).day())
        case .year: return (.month, compact ? 2 : 1, .dateTime.month(.abbreviated))
        }
    }

    /// Weekday and month names are the bar under them; times are instants.
    private var centeredLabels: Bool {
        switch period {
        case .week, .year: return true
        case .hour, .day, .month: return false
        }
    }

    // MARK: Hover and click

    private func bucketEnd(_ start: Date) -> Date? {
        calendar.date(byAdding: period.bucket.calendarComponent, value: 1, to: start)
    }

    private func bucket(at location: CGPoint, proxy: ChartProxy, geometry: GeometryProxy) -> Date? {
        let plot = geometry[proxy.plotAreaFrame]
        guard plot.contains(location) else { return nil }
        guard let date: Date = proxy.value(atX: location.x - plot.origin.x),
              interval.contains(date),
              let start = calendar.dateInterval(of: period.bucket.calendarComponent, for: date)?.start,
              display.buckets[start] != nil else { return nil }
        return start
    }

    /// The segment under the pointer, from the stack's running total.
    private func series(at location: CGPoint, proxy: ChartProxy, geometry: GeometryProxy) -> String? {
        guard let start = bucket(at: location, proxy: proxy, geometry: geometry),
              let stack = display.buckets[start] else { return nil }
        let plot = geometry[proxy.plotAreaFrame]
        guard let value: Double = proxy.value(atY: location.y - plot.origin.y), value >= 0 else { return nil }
        var running = 0.0
        for entry in stack {
            running += Double(entry.value)
            if value <= running { return entry.seriesID }
        }
        return nil
    }

    private static let hoverRows = 6
    private static let cardWidth: CGFloat = 210

    /// Worked out rather than measured: a card that measures itself is drawn
    /// once in the wrong place first, and flickers on every bar.
    private static func cardHeight(rows: Int) -> CGFloat { 47 + CGFloat(rows) * 19 }

    /// Beside the pointer, on the other side near the right edge, never
    /// outside the chart.
    private func cardOffset(size: CGSize, in bounds: CGSize) -> CGSize {
        let gap: CGFloat = 14
        var x = hoverLocation.x + gap
        if x + size.width > bounds.width { x = hoverLocation.x - gap - size.width }
        x = min(max(0, x), max(0, bounds.width - size.width))
        let y = min(max(0, hoverLocation.y - size.height / 2), max(0, bounds.height - size.height))
        return CGSize(width: x, height: y)
    }

    private func hoverCard(for start: Date) -> some View {
        let stack = display.buckets[start] ?? []
        let total = stack.reduce(Int64(0)) { $0 &+ $1.value }
        let shown = stack.sorted { $0.value > $1.value }.prefix(Self.hoverRows)
        return VStack(alignment: .leading, spacing: 5) {
            HStack(alignment: .firstTextBaseline, spacing: 12) {
                Text(period.bucketLabel(start, calendar: calendar))
                    .font(.caption.weight(.semibold))
                Spacer(minLength: 0)
                Text(PSFormat.bytes(total))
                    .font(.caption.weight(.semibold))
                    .monospacedDigit()
            }
            Divider()
            ForEach(Array(shown), id: \.seriesID) { entry in
                HStack(spacing: 6) {
                    Circle().fill(color(entry.seriesID)).frame(width: 7, height: 7)
                    Text(display.series(entry.seriesID)?.name ?? "Other")
                        .font(.caption)
                        .lineLimit(1)
                    Spacer(minLength: 12)
                    Text(PSFormat.bytes(entry.value))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .monospacedDigit()
                }
                .fontWeight(entry.seriesID == selectedKey ? .semibold : .regular)
            }
        }
        .padding(10)
        .frame(width: Self.cardWidth)
        // Solid: a material over coloured bars takes on their colour.
        .background(Color(nsColor: .windowBackgroundColor), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 8, style: .continuous)
            .strokeBorder(Color(nsColor: .separatorColor), lineWidth: 0.5))
        .shadow(color: .black.opacity(0.12), radius: 6, y: 2)
    }

    // MARK: Colour

    private func color(_ seriesID: String) -> Color {
        display.series(seriesID)?.color ?? UsagePalette.other
    }

    private func isDimmed(_ seriesID: String) -> Bool {
        guard let selectedKey else { return false }
        return seriesID != selectedKey
    }

    private var accessibilitySummary: String {
        guard let peak = display.peak else { return "No data used in this period." }
        return "\(PSFormat.bytes(display.total(for: metric))) in total. The busiest was \(period.bucketLabel(peak.start, calendar: calendar)), with \(PSFormat.bytes(peak.value))."
    }
}

// MARK: - Share

/// The period's total, split by app.
///
/// Drawn by hand rather than with `SectorMark`, which needs macOS 14 while
/// FreeSnitch runs on 13. Hovering a slice puts its app in the middle;
/// clicking selects it, as clicking its row does.
struct UsageDonut: View {
    let series: [UsageSeries]
    let total: Int64
    let metric: UsageMetric
    let selectedKey: String?
    let onSelect: (String?) -> Void

    @State private var hoveredKey: String?

    private static let innerRatio: CGFloat = 0.64

    var body: some View {
        GeometryReader { geometry in
            let side = min(geometry.size.width, geometry.size.height)
            let rect = CGRect(x: (geometry.size.width - side) / 2, y: (geometry.size.height - side) / 2,
                              width: side, height: side)
            ZStack {
                if slices.isEmpty {
                    Circle()
                        .strokeBorder(Color(nsColor: .quaternaryLabelColor), lineWidth: side * (1 - Self.innerRatio) / 2)
                        .frame(width: side, height: side)
                } else {
                    ForEach(slices, id: \.series.id) { slice in
                        let emphasised = slice.series.id == focusKey
                        DonutSlice(start: slice.start, end: slice.end, innerRatio: Self.innerRatio)
                            .fill(slice.series.color)
                            .opacity(focusKey == nil || emphasised ? 1 : 0.28)
                            .overlay(DonutSlice(start: slice.start, end: slice.end, innerRatio: Self.innerRatio)
                                .stroke(Color(nsColor: .controlBackgroundColor), lineWidth: slices.count > 1 ? 1.5 : 0))
                            .scaleEffect(emphasised ? 1.035 : 1)
                            .frame(width: side, height: side)
                    }
                }
                centre(side: side)
                    .frame(width: side * Self.innerRatio * 0.9)
            }
            .frame(width: geometry.size.width, height: geometry.size.height)
            .contentShape(Rectangle())
            .onContinuousHover { phase in
                switch phase {
                case .active(let location): hoveredKey = slice(at: location, in: rect)?.series.id
                case .ended: hoveredKey = nil
                }
            }
            .gesture(SpatialTapGesture().onEnded { tap in
                onSelect(slice(at: tap.location, in: rect)?.series.id)
            })
            .animation(.easeOut(duration: 0.15), value: focusKey)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Share of data by app")
        .accessibilityValue(series.prefix(5).map { "\($0.name) \(Self.percent($0.share))" }.joined(separator: ", "))
    }

    private var focusKey: String? { hoveredKey ?? selectedKey }

    @ViewBuilder
    private func centre(side: CGFloat) -> some View {
        let focused = focusKey.flatMap { key in series.first { $0.id == key } }
        VStack(spacing: 1) {
            Text(focused?.name ?? metric.title)
                .font(.caption)
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .truncationMode(.middle)
            Text(PSFormat.bytes(focused?.value ?? total))
                .font((side < 140 ? Font.headline : .title3).weight(.semibold))
                .monospacedDigit()
                .lineLimit(1)
                .minimumScaleFactor(0.6)
            if let focused {
                Text(Self.percent(focused.share))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .monospacedDigit()
            }
        }
        .multilineTextAlignment(.center)
    }

    struct Slice {
        let series: UsageSeries
        let start: Angle
        let end: Angle
    }

    /// A slice too thin to see or to hover is drawn at a minimum width, the
    /// others give up the difference in proportion.
    private var slices: [Slice] {
        let values = series.map { max(0, Double($0.value)) }
        let sum = values.reduce(0, +)
        guard sum > 0 else { return [] }
        let minimum = 0.012
        var fractions = values.map { $0 / sum }
        let small = fractions.indices.filter { fractions[$0] > 0 && fractions[$0] < minimum }
        let borrowed = small.reduce(0.0) { $0 + (minimum - fractions[$1]) }
        let largeSum = fractions.indices.filter { !small.contains($0) }.reduce(0.0) { $0 + fractions[$1] }
        if borrowed > 0, largeSum > borrowed {
            for index in fractions.indices {
                if small.contains(index) { fractions[index] = minimum }
                else { fractions[index] -= borrowed * fractions[index] / largeSum }
            }
        }
        var result: [Slice] = []
        var cursor = -90.0
        for (index, item) in series.enumerated() where fractions[index] > 0 {
            let sweep = fractions[index] * 360
            result.append(Slice(series: item, start: .degrees(cursor), end: .degrees(cursor + sweep)))
            cursor += sweep
        }
        return result
    }

    private func slice(at point: CGPoint, in rect: CGRect) -> Slice? {
        let dx = point.x - rect.midX
        let dy = point.y - rect.midY
        let radius = rect.width / 2
        let distance = (dx * dx + dy * dy).squareRoot()
        guard distance <= radius * 1.04, distance >= radius * Self.innerRatio * 0.96 else { return nil }
        var degrees = atan2(dy, dx) * 180 / .pi
        if degrees < -90 { degrees += 360 }
        return slices.first { degrees >= $0.start.degrees && degrees < $0.end.degrees }
    }

    static func percent(_ share: Double) -> String {
        if share > 0, share < 0.01 { return "<1%" }
        return share.formatted(.percent.precision(.fractionLength(0)))
    }
}

private struct DonutSlice: Shape {
    let start: Angle
    let end: Angle
    let innerRatio: CGFloat

    func path(in rect: CGRect) -> Path {
        let centre = CGPoint(x: rect.midX, y: rect.midY)
        let outer = min(rect.width, rect.height) / 2
        let inner = outer * innerRatio
        var path = Path()
        path.addArc(center: centre, radius: outer, startAngle: start, endAngle: end, clockwise: false)
        path.addArc(center: centre, radius: inner, startAngle: end, endAngle: start, clockwise: true)
        path.closeSubpath()
        return path
    }
}
