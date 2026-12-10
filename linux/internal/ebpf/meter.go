package ebpfmeter

import "net/netip"

type Proto uint16

const (
	ProtoTCP Proto = 6
	ProtoUDP Proto = 17
)

type FlowSample struct {
	PID      uint32
	Comm     string
	RemoteIP netip.Addr
	Port     uint16
	Proto    Proto
	BytesIn  uint64
	BytesOut uint64
}

func commBytesToString(raw [16]int8) string {
	buf := make([]byte, 0, 16)
	for _, b := range raw {
		if b == 0 {
			break
		}
		buf = append(buf, byte(b))
	}
	return string(buf)
}
