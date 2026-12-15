package ncmesh

import (
	"errors"
	"time"
)

// Timers accepts per-endpoint overrides. Zero selects the default.
type Timers struct {
	TickInterval, DiscoveryFastInterval, DiscoveryKeepaliveInterval  time.Duration
	DirectKeepaliveInterval, DirectDeadTimeout, UpgradeRetryInterval time.Duration
}

func (t *Timers) defaults() error {
	for field, value := range map[*time.Duration]time.Duration{
		&t.TickInterval:               20 * time.Millisecond,
		&t.DiscoveryFastInterval:      400 * time.Millisecond,
		&t.DiscoveryKeepaliveInterval: 10 * time.Second,
		&t.DirectKeepaliveInterval:    15 * time.Second,
		&t.DirectDeadTimeout:          4500 * time.Millisecond,
		&t.UpgradeRetryInterval:       30 * time.Second,
	} {
		if *field < 0 {
			return errors.New("negative ncmesh timer")
		}
		if *field == 0 {
			*field = value
		}
	}
	return nil
}
