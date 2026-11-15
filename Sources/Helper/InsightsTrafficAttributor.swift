import Foundation

/// Turns nettop's cumulative per-socket byte counts into deltas that Insights
/// can add to the flows it recorded.
///
/// Flows are recorded by the Network Extension when they open, so they carry
/// no bytes. nettop reports each open socket's running total once a frame.
/// This keeps, per socket, how much has already been handed to the store, and
/// hands over only what is new. A socket whose flow is not in the store yet
/// (the extension's observation can arrive after nettop's first frame) is
/// retried for `retryWindow`, then ignored for the rest of its life, which is
/// what happens on a Mac where the extension is not running at all.
///
/// Not thread-safe; the helper drives it from one serial queue.
final class InsightsTrafficAttributor {
    typealias Key = NetMonitor.SocketKey

    struct Totals: Equatable {
        var bytesIn: Int64
        var bytesOut: Int64
    }

    struct Delta: Equatable {
        let key: Key
        let bytesIn: Int64
        let bytesOut: Int64
    }

    let retryWindow: TimeInterval

    private var latest: [Key: Totals] = [:]
    private var attributed: [Key: Totals] = [:]
    private var pendingSince: [Key: Date] = [:]
    private var abandoned: Set<Key> = []
    private var seenInLastFrame: Set<Key> = []

    init(retryWindow: TimeInterval = 120) {
        self.retryWindow = retryWindow
    }

    /// Records one nettop frame. A socket missing from the frame has closed;
    /// its last totals are kept until the next `deltas` so the bytes it moved
    /// since the previous hand-over are not lost.
    func ingest(_ frame: [Key: Totals]) {
        for (key, totals) in frame { latest[key] = totals }
        seenInLastFrame = Set(frame.keys)
    }

    /// What each socket moved since it was last attributed.
    func deltas(now: Date = Date()) -> [Delta] {
        var result: [Delta] = []
        for (key, totals) in latest where !abandoned.contains(key) {
            var base = attributed[key] ?? Totals(bytesIn: 0, bytesOut: 0)
            // A smaller running total means the key now names a new socket.
            if totals.bytesIn < base.bytesIn || totals.bytesOut < base.bytesOut {
                base = Totals(bytesIn: 0, bytesOut: 0)
                attributed[key] = base
            }
            let bytesIn = totals.bytesIn - base.bytesIn
            let bytesOut = totals.bytesOut - base.bytesOut
            guard bytesIn > 0 || bytesOut > 0 else { continue }
            if pendingSince[key] == nil { pendingSince[key] = now }
            result.append(Delta(key: key, bytesIn: bytesIn, bytesOut: bytesOut))
        }
        return result
    }

    /// Settles the deltas from `deltas`: matched ones are now attributed, and
    /// unmatched ones wait for their flow until the retry window runs out.
    func settle(_ deltas: [Delta], matched: Set<Int>, now: Date = Date()) {
        for (index, delta) in deltas.enumerated() {
            if matched.contains(index) {
                let base = attributed[delta.key] ?? Totals(bytesIn: 0, bytesOut: 0)
                attributed[delta.key] = Totals(bytesIn: base.bytesIn + delta.bytesIn,
                                               bytesOut: base.bytesOut + delta.bytesOut)
                pendingSince[delta.key] = nil
            } else if let since = pendingSince[delta.key], now.timeIntervalSince(since) >= retryWindow {
                abandoned.insert(delta.key)
            }
        }
        // Closed sockets have been handed over, or never will be.
        for key in latest.keys where !seenInLastFrame.contains(key) {
            latest[key] = nil
            attributed[key] = nil
            pendingSince[key] = nil
            abandoned.remove(key)
        }
    }

    var trackedSocketCount: Int { latest.count }
}
