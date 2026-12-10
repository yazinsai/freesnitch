//go:build !linux

package ebpfmeter

import "errors"

type Meter struct{}

func Open() (*Meter, error) {
	return nil, errors.New("eBPF metering is only supported on Linux")
}

func (m *Meter) Hooks() []string { return nil }

func (m *Meter) Drain() ([]FlowSample, error) { return nil, nil }

func (m *Meter) Close() error { return nil }
