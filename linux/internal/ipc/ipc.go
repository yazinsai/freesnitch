package ipc

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/isaaclins/freesnitch/linux/internal/store"
)

type DaemonStatus struct {
	Version            string     `json:"version"`
	Running            bool       `json:"running"`
	MeteringActive     bool       `json:"meteringActive"`
	PID                int        `json:"pid"`
	StartedAt          time.Time  `json:"startedAt"`
	UptimeSeconds      int64      `json:"uptimeSeconds"`
	UsageDatabasePath  string     `json:"usageDatabasePath"`
	UsageDatabaseBytes int64      `json:"usageDatabaseBytes"`
	MeasuringSince     *time.Time `json:"measuringSince,omitempty"`
	EBPFHooks          []string   `json:"ebpfHooks"`
	DNSSnifferActive   bool       `json:"dnsSnifferActive"`
	DNSCacheEntries    int        `json:"dnsCacheEntries"`
	SocketPath         string     `json:"socketPath"`
}

type Handler interface {
	Status() DaemonStatus
	Live() store.LiveSnapshot
	Usage(q store.UsageQuery) (store.UsageReport, error)
}

type Server struct {
	socketPath string
	listener   net.Listener
	httpSrv    *http.Server
}

func StartServer(socketPath string, h Handler) (*Server, error) {
	if socketPath == "" {
		socketPath = store.DefaultSocketPath
	}
	dir := filepath.Dir(socketPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create socket dir %s: %w", dir, err)
	}
	_ = os.Chmod(dir, 0o755)
	_ = os.Remove(socketPath)

	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, fmt.Errorf("listen unix %s: %w", socketPath, err)
	}
	if err := os.Chmod(socketPath, 0o666); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("chmod socket %s: %w", socketPath, err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, http.StatusOK, h.Status())
	})
	mux.HandleFunc("/v1/live", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, http.StatusOK, h.Live())
	})
	mux.HandleFunc("/v1/usage", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 16*1024))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var q store.UsageQuery
		if err := json.Unmarshal(body, &q); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		rep, err := h.Usage(q)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, http.StatusOK, rep)
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		_ = srv.Serve(ln)
	}()

	return &Server{
		socketPath: socketPath,
		listener:   ln,
		httpSrv:    srv,
	}, nil
}

func (s *Server) Close(ctx context.Context) error {
	if s == nil {
		return nil
	}
	err := s.httpSrv.Shutdown(ctx)
	_ = os.Remove(s.socketPath)
	return err
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

type Client struct {
	socketPath string
	httpClient *http.Client
}

func NewClient(socketPath string) *Client {
	if socketPath == "" {
		socketPath = store.DefaultSocketPath
	}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socketPath)
		},
	}
	return &Client{
		socketPath: socketPath,
		httpClient: &http.Client{
			Transport: tr,
			Timeout:   5 * time.Second,
		},
	}
}

func (c *Client) Status(ctx context.Context) (DaemonStatus, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://freesnitchd/v1/status", nil)
	if err != nil {
		return DaemonStatus{}, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return DaemonStatus{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return DaemonStatus{}, fmt.Errorf("daemon status %d: %s", resp.StatusCode, string(bytes.TrimSpace(msg)))
	}
	var out DaemonStatus
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return DaemonStatus{}, err
	}
	return out, nil
}

func (c *Client) Live(ctx context.Context) (store.LiveSnapshot, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://freesnitchd/v1/live", nil)
	if err != nil {
		return store.LiveSnapshot{}, err
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return store.LiveSnapshot{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return store.LiveSnapshot{}, fmt.Errorf("daemon live %d: %s", resp.StatusCode, string(bytes.TrimSpace(msg)))
	}
	var out store.LiveSnapshot
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return store.LiveSnapshot{}, err
	}
	return out, nil
}

func (c *Client) Usage(ctx context.Context, q store.UsageQuery) (store.UsageReport, error) {
	payload, err := json.Marshal(q)
	if err != nil {
		return store.UsageReport{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://freesnitchd/v1/usage", bytes.NewReader(payload))
	if err != nil {
		return store.UsageReport{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return store.UsageReport{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return store.UsageReport{}, fmt.Errorf("daemon usage %d: %s", resp.StatusCode, string(bytes.TrimSpace(msg)))
	}
	var out store.UsageReport
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return store.UsageReport{}, err
	}
	return out, nil
}
