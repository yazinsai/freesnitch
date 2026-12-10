//go:build !linux

package dns

import (
	"context"
	"errors"
)

type Sniffer struct{}

func StartSniffer(ctx context.Context, cache *Cache) (*Sniffer, error) {
	return nil, errors.New("passive DNS sniffing is only supported on Linux")
}

func (s *Sniffer) Active() bool { return false }

func (s *Sniffer) Close() error { return nil }
