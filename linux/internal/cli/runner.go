package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/isaaclins/freesnitch/linux/internal/daemon"
	"github.com/isaaclins/freesnitch/linux/internal/ipc"
	"github.com/isaaclins/freesnitch/linux/internal/store"
	"github.com/mattn/go-isatty"
)

const Version = "0.1.0-linux"

type JSONEnvelope struct {
	Command string     `json:"command"`
	Data    any        `json:"data,omitempty"`
	Error   *JSONError `json:"error,omitempty"`
	OK      bool       `json:"ok"`
}

type JSONError struct {
	Code        string `json:"code"`
	Message     string `json:"message"`
	Remediation string `json:"remediation,omitempty"`
}

type VersionPayload struct {
	Version  string `json:"version"`
	Platform string `json:"platform"`
}

type StatusPayload struct {
	Daemon         ipc.DaemonStatus `json:"daemon"`
	SystemdEnabled string           `json:"systemdEnabled"`
}

type DoctorCheck struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail"`
	Action string `json:"action,omitempty"`
}

type DoctorPayload struct {
	Healthy bool          `json:"healthy"`
	Checks  []DoctorCheck `json:"checks"`
}

type Runner struct {
	Stdout io.Writer
	Stderr io.Writer
	IsTTY  bool
	Now    func() time.Time
	Loc    *time.Location
}

func NewRunner() *Runner {
	return &Runner{
		Stdout: os.Stdout,
		Stderr: os.Stderr,
		IsTTY:  isatty.IsTerminal(os.Stdout.Fd()),
		Now:    time.Now,
		Loc:    time.Local,
	}
}

func (r *Runner) Run(args []string) ExitCode {
	wantsJSON := false
	for _, a := range args {
		if a == "--json" {
			wantsJSON = true
			break
		}
	}

	inv, err := Parse(args, r.now(), r.loc())
	if err != nil {
		return r.handleError(err, wantsJSON, firstNonFlag(args))
	}

	switch inv.Command {
	case CmdHelp:
		fmt.Fprintln(r.Stdout, HelpText)
		return ExitSuccess

	case CmdVersion:
		payload := VersionPayload{
			Version:  Version,
			Platform: runtime.GOOS + "/" + runtime.GOARCH,
		}
		if inv.JSON {
			r.emitEnvelope(true, "version", payload, nil)
		} else {
			fmt.Fprintf(r.Stdout, "freesnitch %s (%s)\n", payload.Version, payload.Platform)
		}
		return ExitSuccess

	case CmdUsage:
		if err := r.runUsage(inv.Usage, inv.JSON); err != nil {
			return r.handleError(err, inv.JSON, "usage")
		}
		return ExitSuccess

	case CmdLive:
		if err := r.runLive(inv.Live, inv.JSON); err != nil {
			return r.handleError(err, inv.JSON, "live")
		}
		return ExitSuccess

	case CmdStatus:
		if err := r.runStatus(inv.SocketPath, inv.JSON); err != nil {
			return r.handleError(err, inv.JSON, "status")
		}
		return ExitSuccess

	case CmdDoctor:
		return r.runDoctor(inv.DBPath, inv.SocketPath, inv.JSON)

	case CmdDaemon:
		if err := r.runDaemon(inv.Daemon); err != nil {
			return r.handleError(err, inv.JSON, "daemon")
		}
		return ExitSuccess

	default:
		return r.handleError(newCLIError(ExitInvalidArgument, "", "Unknown command.", ""), inv.JSON, "unknown")
	}
}

func (r *Runner) runUsage(opts UsageOptions, asJSON bool) error {
	q := store.UsageQuery{
		SchemaVersion:  store.SchemaVersion,
		Since:          opts.Since,
		Until:          opts.Until,
		GroupBy:        opts.GroupBy,
		SortBy:         opts.SortBy,
		AppFilter:      opts.AppFilter,
		HostFilter:     opts.HostFilter,
		Top:            opts.Top,
		IncludeTunnels: opts.IncludeTunnels,
	}

	var report store.UsageReport
	client := ipc.NewClient(opts.SocketPath)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Prefer querying the live daemon so buffered eBPF/in-memory deltas are flushed first.
	if rep, err := client.Usage(ctx, q); err == nil {
		report = rep
	} else {
		// Fallback to direct read-only SQLite access so usage works even if the daemon is stopped.
		st, openErr := store.Open(store.Options{
			Path:     opts.DBPath,
			ReadOnly: true,
			Location: r.loc(),
		})
		if openErr != nil {
			return newCLIError(
				ExitDaemonUnreach, "",
				fmt.Sprintf("Could not reach freesnitchd (%v) or open usage database %s (%v).", err, opts.DBPath, openErr),
				"Ensure freesnitchd.service is running (`sudo systemctl status freesnitchd`).",
			)
		}
		defer st.Close()
		rep, repErr := st.Report(q, r.now())
		if repErr != nil {
			return newCLIError(ExitOperationFailed, "", repErr.Error(), "")
		}
		report = rep
	}

	if asJSON {
		r.emitEnvelope(true, "usage", report, nil)
	} else {
		fmt.Fprintln(r.Stdout, FormatUsageReport(report, r.loc()))
	}
	return nil
}

func (r *Runner) runLive(opts LiveOptions, asJSON bool) error {
	client := ipc.NewClient(opts.SocketPath)
	isInteractive := r.IsTTY && !asJSON && !opts.Once

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	interval := time.Duration(opts.IntervalSeconds * float64(time.Second))
	for {
		reqCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		snap, err := client.Live(reqCtx)
		cancel()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return newCLIError(
				ExitDaemonUnreach, "",
				fmt.Sprintf("Could not connect to freesnitchd at %s: %v", opts.SocketPath, err),
				"Start the daemon with `sudo systemctl start freesnitchd`.",
			)
		}

		entries := filterLiveEntries(snap.Entries, opts)
		if asJSON {
			out := store.LiveSnapshot{
				Timestamp:       snap.Timestamp,
				IntervalSeconds: snap.IntervalSeconds,
				Entries:         entries,
			}
			line, _ := json.Marshal(out)
			fmt.Fprintln(r.Stdout, string(line))
		} else {
			if isInteractive {
				fmt.Fprint(r.Stdout, "\x1b[2J\x1b[H")
			}
			fmt.Fprintln(r.Stdout, FormatLiveSnapshot(snap, entries, r.loc()))
		}

		if opts.Once {
			return nil
		}

		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}

func filterLiveEntries(entries []store.LiveEntry, opts LiveOptions) []store.LiveEntry {
	out := make([]store.LiveEntry, 0, len(entries))
	appFilter := strings.ToLower(strings.TrimSpace(opts.AppFilter))
	hostFilter := strings.ToLower(strings.TrimSpace(opts.HostFilter))
	for _, e := range entries {
		if appFilter == "" && e.Kind == store.AppKindTunnel {
			continue
		}
		if appFilter != "" {
			if !strings.Contains(strings.ToLower(e.AppName), appFilter) &&
				!strings.Contains(strings.ToLower(e.AppKey), appFilter) &&
				!strings.Contains(strings.ToLower(e.AppPath), appFilter) {
				continue
			}
		}
		if hostFilter != "" && !strings.Contains(strings.ToLower(e.Host), hostFilter) {
			continue
		}
		out = append(out, e)
		if len(out) >= opts.Top {
			break
		}
	}
	return out
}

func (r *Runner) runStatus(sockPath string, asJSON bool) error {
	client := ipc.NewClient(sockPath)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	st, err := client.Status(ctx)
	if err != nil {
		return newCLIError(
			ExitDaemonUnreach, "",
			fmt.Sprintf("Could not connect to freesnitchd at %s: %v", sockPath, err),
			"Ensure freesnitchd.service is running (`sudo systemctl status freesnitchd`).",
		)
	}

	systemdState := probeSystemdEnabled()
	payload := StatusPayload{
		Daemon:         st,
		SystemdEnabled: systemdState,
	}

	if asJSON {
		r.emitEnvelope(true, "status", payload, nil)
		return nil
	}

	metering := "off"
	if st.MeteringActive {
		metering = fmt.Sprintf("on (%d eBPF hooks)", len(st.EBPFHooks))
	}
	dnsText := "inactive"
	if st.DNSSnifferActive {
		dnsText = fmt.Sprintf("active (%d cached hosts)", st.DNSCacheEntries)
	}
	lines := []string{
		"FreeSnitch status",
		fmt.Sprintf("  Version:      %s", st.Version),
		fmt.Sprintf("  Auto-start:   systemd freesnitchd.service (%s)", systemdState),
		fmt.Sprintf("  Daemon:       running (pid %d, metering %s)", st.PID, metering),
		fmt.Sprintf("  DNS Sniffer:  %s", dnsText),
		fmt.Sprintf("  Usage DB:     %s (%s)", st.UsageDatabasePath, FormatBytes(st.UsageDatabaseBytes)),
		fmt.Sprintf("  Socket:       %s", st.SocketPath),
	}
	fmt.Fprintln(r.Stdout, strings.Join(lines, "\n"))
	return nil
}

func (r *Runner) runDoctor(dbPath, sockPath string, asJSON bool) ExitCode {
	var checks []DoctorCheck

	// 1. Daemon reachability & metering
	client := ipc.NewClient(sockPath)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	st, daemonErr := client.Status(ctx)
	cancel()

	if daemonErr != nil {
		checks = append(checks, DoctorCheck{
			Name:   "daemon",
			OK:     false,
			Detail: fmt.Sprintf("Unreachable at %s (%v).", sockPath, daemonErr),
			Action: "Start the service with `sudo systemctl enable --now freesnitchd`.",
		})
	} else {
		ok := st.Running && st.MeteringActive
		action := ""
		if !ok {
			action = "Check `journalctl -u freesnitchd -n 50` for eBPF attach errors."
		}
		checks = append(checks, DoctorCheck{
			Name:   "daemon",
			OK:     ok,
			Detail: fmt.Sprintf("Reachable (%s, pid %d), metering %s (%d eBPF hooks).", st.Version, st.PID, boolWord(st.MeteringActive, "active", "stopped"), len(st.EBPFHooks)),
			Action: action,
		})
		dbPath = st.UsageDatabasePath
	}

	// 2. Kernel BTF availability
	if info, err := os.Stat("/sys/kernel/btf/vmlinux"); err == nil && info.Size() > 0 {
		checks = append(checks, DoctorCheck{
			Name:   "btf",
			OK:     true,
			Detail: fmt.Sprintf("/sys/kernel/btf/vmlinux present (%s).", FormatBytes(info.Size())),
		})
	} else {
		checks = append(checks, DoctorCheck{
			Name:   "btf",
			OK:     false,
			Detail: "/sys/kernel/btf/vmlinux not available.",
			Action: "Requires a Linux kernel compiled with CONFIG_DEBUG_INFO_BTF=y.",
		})
	}

	// 3. Usage DB readable by current user
	dbReadable := false
	var dbSize int64
	if f, err := os.Open(dbPath); err == nil {
		dbReadable = true
		_ = f.Close()
		for _, suf := range []string{"", "-wal", "-shm"} {
			if info, err := os.Stat(dbPath + suf); err == nil {
				dbSize += info.Size()
			}
		}
	}
	dbAction := ""
	if !dbReadable {
		dbAction = fmt.Sprintf("Ensure %s exists and is mode 0644 inside a 0755 directory.", dbPath)
	}
	checks = append(checks, DoctorCheck{
		Name:   "usage-db",
		OK:     dbReadable,
		Detail: fmt.Sprintf("%s (%s, readable=%v).", dbPath, FormatBytes(dbSize), dbReadable),
		Action: dbAction,
	})

	// 4. Passive DNS sniffer (when daemon reachable)
	if daemonErr == nil {
		dnsAction := ""
		if !st.DNSSnifferActive {
			dnsAction = "Ensure freesnitchd has CAP_NET_RAW for AF_PACKET DNS sniffing."
		}
		checks = append(checks, DoctorCheck{
			Name:   "dns-sniffer",
			OK:     st.DNSSnifferActive,
			Detail: fmt.Sprintf("AF_PACKET passive DNS %s (%d cached host mappings).", boolWord(st.DNSSnifferActive, "active", "inactive"), st.DNSCacheEntries),
			Action: dnsAction,
		})
	}

	// 5. systemd unit state
	if _, err := exec.LookPath("systemctl"); err == nil {
		active := runSystemctl("is-active", "freesnitchd")
		enabled := runSystemctl("is-enabled", "freesnitchd")
		unitOK := active == "active"
		unitAction := ""
		if !unitOK {
			unitAction = "Run `sudo systemctl enable --now freesnitchd`."
		}
		checks = append(checks, DoctorCheck{
			Name:   "systemd",
			OK:     unitOK,
			Detail: fmt.Sprintf("freesnitchd.service: %s (enabled=%s).", active, enabled),
			Action: unitAction,
		})
	}

	healthy := true
	for _, c := range checks {
		if !c.OK {
			healthy = false
			break
		}
	}

	payload := DoctorPayload{Healthy: healthy, Checks: checks}
	if asJSON {
		r.emitEnvelope(healthy, "doctor", payload, nil)
	} else {
		statusWord := "OK"
		if !healthy {
			statusWord = "PROBLEMS FOUND"
		}
		fmt.Fprintf(r.Stdout, "FreeSnitch doctor: %s\n", statusWord)
		for _, c := range checks {
			mark := "[ok]"
			if !c.OK {
				mark = "[!!]"
			}
			fmt.Fprintf(r.Stdout, "  %s %s: %s\n", mark, c.Name, c.Detail)
			if c.Action != "" {
				fmt.Fprintf(r.Stdout, "       -> %s\n", c.Action)
			}
		}
	}

	if !healthy {
		return ExitOperationFailed
	}
	return ExitSuccess
}

func (r *Runner) runDaemon(opts DaemonOptions) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return daemon.Run(ctx, daemon.Config{
		Version:        Version,
		DBPath:         opts.DBPath,
		SocketPath:     opts.SocketPath,
		SampleInterval: time.Duration(opts.IntervalSeconds * float64(time.Second)),
		FlushInterval:  time.Duration(opts.FlushSeconds * float64(time.Second)),
	})
}

func (r *Runner) emitEnvelope(ok bool, command string, data any, jerr *JSONError) {
	env := JSONEnvelope{
		OK:      ok,
		Command: command,
		Data:    data,
		Error:   jerr,
	}
	fmt.Fprintln(r.Stdout, string(EncodePrettyJSON(env)))
}

func (r *Runner) handleError(err error, asJSON bool, command string) ExitCode {
	if command == "" {
		command = "unknown"
	}
	if ce, ok := err.(*CLIError); ok {
		if asJSON {
			r.emitEnvelope(false, command, nil, &JSONError{
				Code:        ce.Code,
				Message:     ce.Message,
				Remediation: ce.Remediation,
			})
		} else {
			fmt.Fprintf(r.Stderr, "Error: %s\n", ce.Message)
			if ce.Remediation != "" {
				fmt.Fprintf(r.Stderr, "Hint: %s\n", ce.Remediation)
			}
		}
		return ce.ExitCode
	}

	if asJSON {
		r.emitEnvelope(false, command, nil, &JSONError{
			Code:    "internal_error",
			Message: err.Error(),
		})
	} else {
		fmt.Fprintf(r.Stderr, "Error: %s\n", err.Error())
	}
	return ExitOperationFailed
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Runner) loc() *time.Location {
	if r.Loc != nil {
		return r.Loc
	}
	return time.Local
}

func firstNonFlag(args []string) string {
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			return a
		}
	}
	return "unknown"
}

func boolWord(b bool, t, f string) string {
	if b {
		return t
	}
	return f
}

func probeSystemdEnabled() string {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return "unavailable"
	}
	return runSystemctl("is-enabled", "freesnitchd")
}

func runSystemctl(args ...string) string {
	out, err := exec.Command("systemctl", args...).CombinedOutput()
	s := strings.TrimSpace(string(out))
	if s != "" {
		return s
	}
	if err != nil {
		return "unknown"
	}
	return "ok"
}
