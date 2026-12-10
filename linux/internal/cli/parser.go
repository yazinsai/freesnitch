package cli

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/isaaclins/freesnitch/linux/internal/store"
)

type ExitCode int

const (
	ExitSuccess         ExitCode = 0
	ExitInvalidArgument ExitCode = 2
	ExitDaemonUnreach   ExitCode = 3
	ExitVersionMismatch ExitCode = 4
	ExitOperationFailed ExitCode = 5
)

type CLIError struct {
	ExitCode    ExitCode
	Code        string
	Message     string
	Remediation string
}

func (e *CLIError) Error() string {
	return e.Message
}

func newCLIError(exit ExitCode, code, message, remediation string) *CLIError {
	if code == "" {
		switch exit {
		case ExitSuccess:
			code = "ok"
		case ExitInvalidArgument:
			code = "invalid_argument"
		case ExitDaemonUnreach:
			code = "helper_unreachable"
		case ExitVersionMismatch:
			code = "helper_version_mismatch"
		default:
			code = "operation_failed"
		}
	}
	return &CLIError{
		ExitCode:    exit,
		Code:        code,
		Message:     message,
		Remediation: remediation,
	}
}

type CommandKind string

const (
	CmdUsage   CommandKind = "usage"
	CmdLive    CommandKind = "live"
	CmdStatus  CommandKind = "status"
	CmdDoctor  CommandKind = "doctor"
	CmdVersion CommandKind = "version"
	CmdDaemon  CommandKind = "daemon"
	CmdHelp    CommandKind = "help"
)

type UsageOptions struct {
	Since          time.Time
	Until          time.Time
	GroupBy        store.GroupBy
	SortBy         store.SortBy
	AppFilter      string
	HostFilter     string
	Top            int
	IncludeTunnels bool
	DBPath         string
	SocketPath     string
}

type LiveOptions struct {
	AppFilter       string
	HostFilter      string
	Top             int
	IntervalSeconds float64
	Once            bool
	SocketPath      string
}

type DaemonOptions struct {
	DBPath          string
	SocketPath      string
	IntervalSeconds float64
	FlushSeconds    float64
}

type Invocation struct {
	Command    CommandKind
	JSON       bool
	Usage      UsageOptions
	Live       LiveOptions
	Daemon     DaemonOptions
	DBPath     string
	SocketPath string
}

const HelpText = `Usage: freesnitch <command> [options]

Bandwidth:
  usage   [--since 1h|24h|7d|30d|YYYY-MM-DD|RFC3339] [--until ...]
          [--by app|host|app-host] [--sort total|out|in]
          [--app NAME] [--host HOST] [--top N] [--include-tunnels] [--json]
  live    [--app NAME] [--host HOST] [--top N] [--interval SEC]
          [--once] [--json]

Diagnostics:
  status  [--json]
  doctor  [--json]
  version [--json]
  help

Daemon:
  daemon  [--db PATH] [--socket PATH] [--interval SEC] [--flush-interval SEC]

Examples:
  freesnitch usage --since 24h --by app-host --top 15
  freesnitch usage --since 7d --app curl --by host
  freesnitch usage --since 1h --sort out --json
  freesnitch live --app python3
  freesnitch status
  freesnitch doctor`

func defaultDBPath() string {
	if v := strings.TrimSpace(os.Getenv("FREESNITCH_DB")); v != "" {
		return v
	}
	return store.DefaultDBPath
}

func defaultSocketPath() string {
	if v := strings.TrimSpace(os.Getenv("FREESNITCH_SOCKET")); v != "" {
		return v
	}
	return store.DefaultSocketPath
}

func Parse(arguments []string, now time.Time, loc *time.Location) (Invocation, error) {
	if loc == nil {
		loc = time.Local
	}
	var jsonOut bool
	filtered := make([]string, 0, len(arguments))
	for _, arg := range arguments {
		if arg == "--json" {
			jsonOut = true
		} else {
			filtered = append(filtered, arg)
		}
	}

	inv := Invocation{
		JSON:       jsonOut,
		DBPath:     defaultDBPath(),
		SocketPath: defaultSocketPath(),
	}
	if len(filtered) == 0 {
		inv.Command = CmdHelp
		return inv, nil
	}

	first := filtered[0]
	rest := filtered[1:]
	if first == "-h" || first == "--help" || first == "help" {
		inv.Command = CmdHelp
		return inv, nil
	}
	for _, a := range rest {
		if a == "-h" || a == "--help" {
			inv.Command = CmdHelp
			return inv, nil
		}
	}

	switch first {
	case "version", "--version", "-V":
		inv.Command = CmdVersion
		return inv, nil
	case "status":
		if err := parseCommonFlags(rest, "status", &inv.DBPath, &inv.SocketPath); err != nil {
			return Invocation{}, err
		}
		inv.Command = CmdStatus
		return inv, nil
	case "doctor":
		if err := parseCommonFlags(rest, "doctor", &inv.DBPath, &inv.SocketPath); err != nil {
			return Invocation{}, err
		}
		inv.Command = CmdDoctor
		return inv, nil
	case "usage":
		opts, err := parseUsage(rest, now, loc, inv.DBPath, inv.SocketPath)
		if err != nil {
			return Invocation{}, err
		}
		inv.Command = CmdUsage
		inv.Usage = opts
		return inv, nil
	case "live":
		opts, err := parseLive(rest, inv.SocketPath)
		if err != nil {
			return Invocation{}, err
		}
		inv.Command = CmdLive
		inv.Live = opts
		return inv, nil
	case "daemon":
		opts, err := parseDaemon(rest, inv.DBPath, inv.SocketPath)
		if err != nil {
			return Invocation{}, err
		}
		inv.Command = CmdDaemon
		inv.Daemon = opts
		return inv, nil
	default:
		return Invocation{}, newCLIError(
			ExitInvalidArgument, "",
			fmt.Sprintf("Unknown command `%s`.", first),
			"Run `freesnitch help` to see available commands.",
		)
	}
}

func parseCommonFlags(args []string, cmd string, dbPath, sockPath *string) error {
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--db":
			v, err := nextValue(args, &i, "--db")
			if err != nil {
				return err
			}
			*dbPath = v
		case "--socket":
			v, err := nextValue(args, &i, "--socket")
			if err != nil {
				return err
			}
			*sockPath = v
		default:
			return newCLIError(ExitInvalidArgument, "", fmt.Sprintf("Unexpected arguments for `%s`: %s.", cmd, strings.Join(args[i:], " ")), "")
		}
	}
	return nil
}

func ParseDateSpec(raw string, now time.Time, loc *time.Location, isUntil bool) (time.Time, error) {
	if loc == nil {
		loc = time.Local
	}
	value := strings.TrimSpace(raw)
	lower := strings.ToLower(value)
	localNow := now.In(loc)

	switch lower {
	case "now":
		return now, nil
	case "today":
		start := time.Date(localNow.Year(), localNow.Month(), localNow.Day(), 0, 0, 0, 0, loc)
		if isUntil {
			return now, nil
		}
		return start, nil
	case "yesterday":
		startOfToday := time.Date(localNow.Year(), localNow.Month(), localNow.Day(), 0, 0, 0, 0, loc)
		if isUntil {
			return startOfToday, nil
		}
		return startOfToday.AddDate(0, 0, -1), nil
	}

	// Relative duration: 15m, 1h, 24h, 7d, 30d, 2w, 30s
	if len(lower) >= 2 {
		unit := lower[len(lower)-1]
		numStr := lower[:len(lower)-1]
		if amount, err := strconv.ParseFloat(numStr, 64); err == nil && amount > 0 {
			var sec float64
			switch unit {
			case 's':
				sec = amount
			case 'm':
				sec = amount * 60
			case 'h':
				sec = amount * 3600
			case 'd':
				sec = amount * 86400
			case 'w':
				sec = amount * 7 * 86400
			}
			if sec > 0 {
				return now.Add(-time.Duration(sec * float64(time.Second))), nil
			}
		}
	}

	// YYYY-MM-DD (local date)
	if day, err := time.ParseInLocation("2006-01-02", value, loc); err == nil {
		if isUntil {
			return day.AddDate(0, 0, 1), nil
		}
		return day, nil
	}

	// RFC3339 / RFC3339Nano
	if t, err := time.Parse(time.RFC3339Nano, value); err == nil {
		return t, nil
	}
	if t, err := time.Parse(time.RFC3339, value); err == nil {
		return t, nil
	}

	return time.Time{}, newCLIError(
		ExitInvalidArgument, "",
		fmt.Sprintf("Invalid time `%s`.", raw),
		"Use a relative window like 1h, 24h, 7d, 30d, today, yesterday, YYYY-MM-DD, or RFC3339.",
	)
}

func parseUsage(args []string, now time.Time, loc *time.Location, dbPath, sockPath string) (UsageOptions, error) {
	opts := UsageOptions{
		Since:      now.Add(-24 * time.Hour),
		Until:      now,
		GroupBy:    store.GroupByApp,
		SortBy:     store.SortByTotal,
		Top:        20,
		DBPath:     dbPath,
		SocketPath: sockPath,
	}

	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch arg {
		case "--since":
			v, err := nextValue(args, &i, arg)
			if err != nil {
				return opts, err
			}
			t, err := ParseDateSpec(v, now, loc, false)
			if err != nil {
				return opts, err
			}
			opts.Since = t
		case "--until":
			v, err := nextValue(args, &i, arg)
			if err != nil {
				return opts, err
			}
			t, err := ParseDateSpec(v, now, loc, true)
			if err != nil {
				return opts, err
			}
			opts.Until = t
		case "--by":
			v, err := nextValue(args, &i, arg)
			if err != nil {
				return opts, err
			}
			g, ok := store.ParseGroupBy(v)
			if !ok {
				return opts, newCLIError(ExitInvalidArgument, "", fmt.Sprintf("Invalid --by value `%s`. Expected: app, host, or app-host.", v), "")
			}
			opts.GroupBy = g
		case "--sort":
			v, err := nextValue(args, &i, arg)
			if err != nil {
				return opts, err
			}
			s, ok := store.ParseSortBy(v)
			if !ok {
				return opts, newCLIError(ExitInvalidArgument, "", fmt.Sprintf("Invalid --sort value `%s`. Expected: total, out, or in.", v), "")
			}
			opts.SortBy = s
		case "--app":
			v, err := nextValue(args, &i, arg)
			if err != nil {
				return opts, err
			}
			opts.AppFilter = v
		case "--host":
			v, err := nextValue(args, &i, arg)
			if err != nil {
				return opts, err
			}
			opts.HostFilter = v
		case "--top":
			v, err := nextValue(args, &i, arg)
			if err != nil {
				return opts, err
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > store.MaxTop {
				return opts, newCLIError(ExitInvalidArgument, "", fmt.Sprintf("Invalid --top value `%s`. Expected 1..%d.", v, store.MaxTop), "")
			}
			opts.Top = n
		case "--include-tunnels":
			opts.IncludeTunnels = true
		case "--db":
			v, err := nextValue(args, &i, arg)
			if err != nil {
				return opts, err
			}
			opts.DBPath = v
		case "--socket":
			v, err := nextValue(args, &i, arg)
			if err != nil {
				return opts, err
			}
			opts.SocketPath = v
		default:
			return opts, newCLIError(ExitInvalidArgument, "", fmt.Sprintf("Unknown option `%s` for `usage`.", arg), "")
		}
	}

	if !opts.Since.Before(opts.Until) {
		return opts, newCLIError(ExitInvalidArgument, "", "`--since` must be earlier than `--until`.", "")
	}
	return opts, nil
}

func parseLive(args []string, sockPath string) (LiveOptions, error) {
	opts := LiveOptions{
		Top:             20,
		IntervalSeconds: 2,
		SocketPath:      sockPath,
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch arg {
		case "--app":
			v, err := nextValue(args, &i, arg)
			if err != nil {
				return opts, err
			}
			opts.AppFilter = v
		case "--host":
			v, err := nextValue(args, &i, arg)
			if err != nil {
				return opts, err
			}
			opts.HostFilter = v
		case "--top":
			v, err := nextValue(args, &i, arg)
			if err != nil {
				return opts, err
			}
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 200 {
				return opts, newCLIError(ExitInvalidArgument, "", fmt.Sprintf("Invalid --top value `%s`. Expected 1..200.", v), "")
			}
			opts.Top = n
		case "--interval":
			v, err := nextValue(args, &i, arg)
			if err != nil {
				return opts, err
			}
			secs, err := strconv.ParseFloat(v, 64)
			if err != nil || secs < 1 || secs > 60 {
				return opts, newCLIError(ExitInvalidArgument, "", fmt.Sprintf("Invalid --interval value `%s`. Expected 1..60 seconds.", v), "")
			}
			opts.IntervalSeconds = secs
		case "--once":
			opts.Once = true
		case "--socket":
			v, err := nextValue(args, &i, arg)
			if err != nil {
				return opts, err
			}
			opts.SocketPath = v
		default:
			return opts, newCLIError(ExitInvalidArgument, "", fmt.Sprintf("Unknown option `%s` for `live`.", arg), "")
		}
	}
	return opts, nil
}

func parseDaemon(args []string, dbPath, sockPath string) (DaemonOptions, error) {
	opts := DaemonOptions{
		DBPath:          dbPath,
		SocketPath:      sockPath,
		IntervalSeconds: 2,
		FlushSeconds:    10,
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch arg {
		case "--db":
			v, err := nextValue(args, &i, arg)
			if err != nil {
				return opts, err
			}
			opts.DBPath = v
		case "--socket":
			v, err := nextValue(args, &i, arg)
			if err != nil {
				return opts, err
			}
			opts.SocketPath = v
		case "--interval":
			v, err := nextValue(args, &i, arg)
			if err != nil {
				return opts, err
			}
			secs, err := strconv.ParseFloat(v, 64)
			if err != nil || secs < 0.5 || secs > 60 {
				return opts, newCLIError(ExitInvalidArgument, "", fmt.Sprintf("Invalid --interval value `%s`. Expected 0.5..60 seconds.", v), "")
			}
			opts.IntervalSeconds = secs
		case "--flush-interval":
			v, err := nextValue(args, &i, arg)
			if err != nil {
				return opts, err
			}
			secs, err := strconv.ParseFloat(v, 64)
			if err != nil || secs < 1 || secs > 300 {
				return opts, newCLIError(ExitInvalidArgument, "", fmt.Sprintf("Invalid --flush-interval value `%s`. Expected 1..300 seconds.", v), "")
			}
			opts.FlushSeconds = secs
		default:
			return opts, newCLIError(ExitInvalidArgument, "", fmt.Sprintf("Unknown option `%s` for `daemon`.", arg), "")
		}
	}
	return opts, nil
}

func nextValue(args []string, index *int, flag string) (string, error) {
	if *index+1 >= len(args) {
		return "", newCLIError(ExitInvalidArgument, "", fmt.Sprintf("Missing value for `%s`.", flag), "")
	}
	*index++
	return args[*index], nil
}
