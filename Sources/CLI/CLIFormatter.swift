import Foundation

enum CLIFormatter {
    static func formatBytes(_ bytes: Int64) -> String {
        formatDoubleBytes(Double(max(0, bytes)))
    }

    static func formatRate(_ bytesPerSec: Double) -> String {
        formatDoubleBytes(max(0, bytesPerSec)) + "/s"
    }

    private static func formatDoubleBytes(_ value: Double) -> String {
        let units = ["B", "KB", "MB", "GB", "TB"]
        var v = value
        var idx = 0
        while v >= 1024 && idx < units.count - 1 {
            v /= 1024
            idx += 1
        }
        if idx == 0 {
            return String(format: "%.0f %@", v, units[idx])
        }
        if v >= 100 {
            return String(format: "%.0f %@", v, units[idx])
        }
        return String(format: "%.1f %@", v, units[idx])
    }

    static func formatUsageReport(_ report: UsageReport) -> String {
        var lines: [String] = []
        let fmt = ISO8601DateFormatter()
        fmt.formatOptions = [.withFullDate, .withTime, .withSpaceBetweenDateAndTime, .withColonSeparatorInTime]
        fmt.timeZone = .current
        lines.append("Usage (\(report.groupBy.rawValue), \(report.resolution.label) buckets): \(fmt.string(from: report.since)) -> \(fmt.string(from: report.until))")

        if report.rows.isEmpty {
            lines.append("  No traffic recorded in this window.")
        } else {
            var tableRows: [[String]] = []
            let headers: [String]
            let rightAligned: Set<Int>

            switch report.groupBy {
            case .app:
                headers = ["APP", "IN", "OUT", "TOTAL"]
                rightAligned = [1, 2, 3]
                for row in report.rows {
                    let label = (row.appName ?? row.appKey ?? "unknown") + (row.kind == .tunnel ? " [tunnel]" : "")
                    tableRows.append([label, formatBytes(row.bytesIn), formatBytes(row.bytesOut), formatBytes(row.totalBytes)])
                }
            case .host:
                headers = ["HOST", "IN", "OUT", "TOTAL"]
                rightAligned = [1, 2, 3]
                for row in report.rows {
                    tableRows.append([row.host ?? UsageLimits.unattributedHost, formatBytes(row.bytesIn), formatBytes(row.bytesOut), formatBytes(row.totalBytes)])
                }
            case .appHost:
                headers = ["APP", "HOST", "IN", "OUT", "TOTAL"]
                rightAligned = [2, 3, 4]
                for row in report.rows {
                    let label = (row.appName ?? row.appKey ?? "unknown") + (row.kind == .tunnel ? " [tunnel]" : "")
                    tableRows.append([label, row.host ?? UsageLimits.unattributedHost, formatBytes(row.bytesIn), formatBytes(row.bytesOut), formatBytes(row.totalBytes)])
                }
            }
            lines.append(renderTable(headers: headers, rows: tableRows, rightAligned: rightAligned))
        }

        lines.append("Total: \(formatBytes(report.totalBytesIn)) in, \(formatBytes(report.totalBytesOut)) out (\(formatBytes(report.totalBytes)) total)")
        if !report.tunnelRows.isEmpty {
            let summary = report.tunnelRows.map { "\($0.appName ?? "tunnel") \(formatBytes($0.totalBytes))" }.joined(separator: ", ")
            lines.append("VPN/Tunnels (excluded from total to avoid double-counting): \(summary)")
        }
        return lines.joined(separator: "\n")
    }

    static func formatLiveSnapshot(_ snapshot: UsageLiveSnapshot, entries: [UsageLiveEntry]) -> String {
        let fmt = DateFormatter()
        fmt.dateFormat = "HH:mm:ss"
        let totalIn = entries.reduce(0.0) { $0 + $1.bytesInPerSec }
        let totalOut = entries.reduce(0.0) { $0 + $1.bytesOutPerSec }
        var lines: [String] = [
            "Live bandwidth @ \(fmt.string(from: snapshot.timestamp))  in \(formatRate(totalIn))  out \(formatRate(totalOut))"
        ]
        if entries.isEmpty {
            lines.append("  (idle)")
        } else {
            let rows = entries.map { e in
                let label = e.appName + (e.kind == .tunnel ? " [tunnel]" : "")
                return [label, e.host, formatRate(e.bytesInPerSec), formatRate(e.bytesOutPerSec)]
            }
            lines.append(renderTable(headers: ["APP", "HOST", "IN/s", "OUT/s"], rows: rows, rightAligned: [2, 3]))
        }
        return lines.joined(separator: "\n")
    }

    static func formatRules(_ rules: [Rule]) -> String {
        if rules.isEmpty {
            return "No rules configured (default-allow mode)."
        }
        let rows = rules.map { rule -> [String] in
            let shortId = String(rule.id.uuidString.prefix(8)).lowercased()
            let action = rule.action.rawValue
            let app = rule.processName ?? rule.processBundleId ?? rule.processPath ?? "*"
            let host = rule.remoteHost ?? rule.remoteIP ?? "*"
            let port = rule.remotePort.map(String.init) ?? "*"
            let dir = rule.direction.rawValue
            return [shortId, action, app, host, port, dir]
        }
        return renderTable(headers: ["ID", "ACTION", "APP", "HOST", "PORT", "DIR"], rows: rows, rightAligned: [4])
    }

    static func renderTable(headers: [String], rows: [[String]], rightAligned: Set<Int>) -> String {
        var widths = headers.map(\.count)
        for row in rows {
            for (idx, cell) in row.enumerated() where idx < widths.count {
                widths[idx] = max(widths[idx], cell.count)
            }
        }
        func formatRow(_ cells: [String]) -> String {
            cells.enumerated().map { idx, cell in
                let width = idx < widths.count ? widths[idx] : cell.count
                let pad = max(0, width - cell.count)
                if rightAligned.contains(idx) {
                    return String(repeating: " ", count: pad) + cell
                }
                return cell + String(repeating: " ", count: pad)
            }.joined(separator: "  ")
        }
        var output = [formatRow(headers)]
        output.append(widths.map { String(repeating: "-", count: $0) }.joined(separator: "  "))
        for row in rows { output.append(formatRow(row)) }
        return output.joined(separator: "\n")
    }

    static func encodeJSON<T: Encodable>(_ value: T) -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        return (try? encoder.encode(value)) ?? Data("{}".utf8)
    }

    static func writeStdout(_ text: String) {
        let data = Data((text.hasSuffix("\n") ? text : text + "\n").utf8)
        FileHandle.standardOutput.write(data)
    }

    static func writeStderr(_ text: String) {
        let data = Data((text.hasSuffix("\n") ? text : text + "\n").utf8)
        FileHandle.standardError.write(data)
    }
}
