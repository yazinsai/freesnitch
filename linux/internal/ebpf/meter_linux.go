//go:build linux

package ebpfmeter

import (
	"errors"
	"fmt"
	"net/netip"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

const (
	afInet  = 2
	afInet6 = 10
)

type Meter struct {
	objs  meterObjects
	links []link.Link
	hooks []string
}

func Open() (*Meter, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("remove memlock rlimit: %w", err)
	}

	var objs meterObjects
	if err := loadMeterObjects(&objs, nil); err != nil {
		return nil, fmt.Errorf("load eBPF meter objects: %w", err)
	}

	m := &Meter{objs: objs}
	progs := []struct {
		name string
		prog *ebpf.Program
	}{
		{"fexit/tcp_sendmsg", objs.TcpSendmsgExit},
		{"fentry/tcp_cleanup_rbuf", objs.TcpCleanupRbufEntry},
		{"fexit/udp_sendmsg", objs.UdpSendmsgExit},
		{"fexit/udpv6_sendmsg", objs.Udpv6SendmsgExit},
		{"fexit/udp_recvmsg", objs.UdpRecvmsgExit},
		{"fexit/udpv6_recvmsg", objs.Udpv6RecvmsgExit},
	}

	for _, item := range progs {
		l, err := link.AttachTracing(link.TracingOptions{
			Program: item.prog,
		})
		if err != nil {
			_ = m.Close()
			return nil, fmt.Errorf("attach %s: %w", item.name, err)
		}
		m.links = append(m.links, l)
		m.hooks = append(m.hooks, item.name)
	}

	return m, nil
}

func (m *Meter) Hooks() []string {
	out := make([]string, len(m.hooks))
	copy(out, m.hooks)
	return out
}

func (m *Meter) Drain() ([]FlowSample, error) {
	if m == nil || m.objs.TrafficMap == nil {
		return nil, nil
	}

	var samples []FlowSample
	var cursor ebpf.MapBatchCursor
	const batchSize = 512
	keys := make([]meterFlowKey, batchSize)
	vals := make([]meterFlowVal, batchSize)

	batchSupported := true
	for {
		n, err := m.objs.TrafficMap.BatchLookupAndDelete(&cursor, keys, vals, nil)
		for i := 0; i < n; i++ {
			if s, ok := decodeSample(keys[i], vals[i]); ok {
				samples = append(samples, s)
			}
		}
		if err != nil {
			if errors.Is(err, ebpf.ErrKeyNotExist) {
				break
			}
			if errors.Is(err, ebpf.ErrNotSupported) {
				batchSupported = false
				break
			}
			return samples, fmt.Errorf("batch drain traffic_map: %w", err)
		}
		if n == 0 {
			break
		}
	}

	if !batchSupported {
		var toDelete []meterFlowKey
		iter := m.objs.TrafficMap.Iterate()
		var k meterFlowKey
		var v meterFlowVal
		for iter.Next(&k, &v) {
			toDelete = append(toDelete, k)
		}
		for _, dk := range toDelete {
			var dv meterFlowVal
			if err := m.objs.TrafficMap.LookupAndDelete(&dk, &dv); err == nil {
				if s, ok := decodeSample(dk, dv); ok {
					samples = append(samples, s)
				}
			}
		}
	}

	return samples, nil
}

func (m *Meter) Close() error {
	var firstErr error
	for _, l := range m.links {
		if err := l.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	m.links = nil
	if err := m.objs.Close(); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

func decodeSample(k meterFlowKey, v meterFlowVal) (FlowSample, bool) {
	if v.BytesIn == 0 && v.BytesOut == 0 {
		return FlowSample{}, false
	}
	var addr netip.Addr
	switch k.Family {
	case afInet:
		addr = netip.AddrFrom4([4]byte{k.Addr[0], k.Addr[1], k.Addr[2], k.Addr[3]})
	case afInet6:
		addr = netip.AddrFrom16(k.Addr).Unmap()
	default:
		return FlowSample{}, false
	}
	if !addr.IsValid() || addr.IsLoopback() || addr.IsUnspecified() {
		return FlowSample{}, false
	}
	return FlowSample{
		PID:      k.Pid,
		Comm:     commBytesToString(v.Comm),
		RemoteIP: addr,
		Port:     k.Dport,
		Proto:    Proto(k.Proto),
		BytesIn:  v.BytesIn,
		BytesOut: v.BytesOut,
	}, true
}
