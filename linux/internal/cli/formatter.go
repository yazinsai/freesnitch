package cli

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/isaaclins/freesnitch/linux/internal/store"
)

func FormatBytes(bytes int64) string {
	if bytes < 0 {
		bytes = 0
	}
	return formatDoubleBytes(float64(bytes))
}

func FormatRate(bytesPerSec float64) string {
	if bytesPerSec < 0 || math.IsNaN(bytesPerSec) {
		bytesPerSec = 0
	}
	return formatDoubleBytes(bytesPerSec) + "/s"
}

func formatDoubleBytes(value float64) string {
	units := []string{"B", "KB", "MB", "GB", "TB"}
	v := value
	idx := 0
	for v >= 1024 && idx < len(units)-1 {
		v /= 1024
		idx++
	}
	if idx == 0 || v >= 100 {
		return fmt.Sprintf("%.0f %s", v, units[idx])
	}
	return fmt.Sprintf("%.1f %s", v, units[idx])
}

func FormatUsageReport(report store.UsageReport, loc *time.Location) string {
	if loc == nil {
		loc = time.Local
	}
	var lines []string
	const headerTimeFmt = "2006-01-02 15:04:05"
	lines = append(lines, fmt.Sprintf(
		"Usage (%s, %s buckets): %s -> %s",
		report.GroupBy,
		report.Resolution.Label(),
		report.Since.In(loc).Format(headerTimeFmt),
		report.Until.In(loc).Format(headerTimeFmt),
	))

	if len(report.Rows) == 0 {
		lines = append(lines, "  No traffic recorded in this window.")
	} else {
		var headers []string
		var rightAligned map[int]bool
		tableRows := make([][]string, 0, len(report.Rows))

		switch report.GroupBy {
		case store.GroupByApp:
			headers = []string{"APP", "IN", "OUT", "TOTAL"}
			rightAligned = map[int]bool{1: true, 2: true, 3: true}
			for _, row := range report.Rows {
				label := rowAppLabel(row)
				tableRows = append(tableRows, []string{
					label, FormatBytes(row.BytesIn), FormatBytes(row.BytesOut), FormatBytes(row.TotalBytes()),
				})
			}
		case store.GroupByHost:
			headers = []string{"HOST", "IN", "OUT", "TOTAL"}
			rightAligned = map[int]bool{1: true, 2: true, 3: true}
			for _, row := range report.Rows {
				host := row.Host
				if host == "" {
					host = store.UnattributedHost
				}
				tableRows = append(tableRows, []string{
					host, FormatBytes(row.BytesIn), FormatBytes(row.BytesOut), FormatBytes(row.TotalBytes()),
				})
			}
		default: // app-host
			headers = []string{"APP", "HOST", "IN", "OUT", "TOTAL"}
			rightAligned = map[int]bool{2: true, 3: true, 4: true}
			for _, row := range report.Rows {
				label := rowAppLabel(row)
				host := row.Host
				if host == "" {
					host = store.UnattributedHost
				}
				tableRows = append(tableRows, []string{
					label, host, FormatBytes(row.BytesIn), FormatBytes(row.BytesOut), FormatBytes(row.TotalBytes()),
				})
			}
		}

		lines = append(lines, RenderTable(headers, tableRows, rightAligned))
	}

	lines = append(lines, fmt.Sprintf(
		"Total: %s in, %s out (%s total)",
		FormatBytes(report.TotalBytesIn),
		FormatBytes(report.TotalBytesOut),
		FormatBytes(report.TotalBytes()),
	))

	if len(report.TunnelRows) > 0 {
		parts := make([]string, 0, len(report.TunnelRows))
		for _, r := range report.TunnelRows {
			name := r.AppName
			if name == "" {
				name = "tunnel"
			}
			parts = append(parts, fmt.Sprintf("%s %s", name, FormatBytes(r.TotalBytes())))
		}
		lines = append(lines, fmt.Sprintf(
			"VPN/Tunnels (excluded from total to avoid double-counting): %s",
			strings.Join(parts, ", "),
		))
	}

	return strings.Join(lines, "\n")
}

func FormatLiveSnapshot(snapshot store.LiveSnapshot, entries []store.LiveEntry, loc *time.Location) string {
	if loc == nil {
		loc = time.Local
	}
	var totalIn, totalOut float64
	for _, e := range entries {
		totalIn += e.BytesInPerSec
		totalOut += e.BytesOutPerSec
	}
	lines := []string{
		fmt.Sprintf(
			"Live bandwidth @ %s  in %s  out %s",
			snapshot.Timestamp.In(loc).Format("15:04:05"),
			FormatRate(totalIn),
			FormatRate(totalOut),
		),
	}
	if len(entries) == 0 {
		lines = append(lines, "  (idle)")
	} else {
		rows := make([][]string, 0, len(entries))
		for _, e := range entries {
			label := e.AppName
			if e.Kind == store.AppKindTunnel {
				label += " [tunnel]"
			}
			rows = append(rows, []string{
				label, e.Host, FormatRate(e.BytesInPerSec), FormatRate(e.BytesOutPerSec),
			})
		}
		lines = append(lines, RenderTable([]string{"APP", "HOST", "IN/s", "OUT/s"}, rows, map[int]bool{2: true, 3: true}))
	}
	return strings.Join(lines, "\n")
}

func RenderTable(headers []string, rows [][]string, rightAligned map[int]bool) string {
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = utf8.RuneCountInString(h)
	}
	for _, row := range rows {
		for i, cell := range row {
			if i < len(widths) {
				if l := utf8.RuneCountInString(cell); l > widths[i] {
					widths[i] = l
				}
			}
		}
	}

	formatRow := func(cells []string) string {
		parts := make([]string, len(cells))
		for i, cell := range cells {
			w := utf8.RuneCountInString(cell)
			if i < len(widths) {
				w = widths[i]
			}
			pad := w - utf8.RuneCountInString(cell)
			if pad < 0 {
				pad = 0
			}
			if rightAligned[i] {
				parts[i] = strings.Repeat(" ", pad) + cell
			} else {
				parts[i] = cell + strings.Repeat(" ", pad)
			}
		}
		return strings.Join(parts, "  ")
	}

	out := make([]string, 0, len(rows)+2)
	out = append(out, formatRow(headers))
	sep := make([]string, len(widths))
	for i, w := range widths {
		sep[i] = strings.Repeat("-", w)
	}
	out = append(out, strings.Join(sep, "  "))
	for _, row := range rows {
		out = append(out, formatRow(row))
	}
	return strings.Join(out, "\n")
}

func rowAppLabel(row store.UsageRow) string {
	label := row.AppName
	if label == "" {
		label = row.AppKey
	}
	if label == "" {
		label = "unknown"
	}
	if row.Kind == store.AppKindTunnel {
		label += " [tunnel]"
	}
	return label
}

func EncodePrettyJSON(v any) []byte {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return []byte("{}")
	}
	return b
}
