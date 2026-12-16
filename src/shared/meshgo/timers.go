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

// TCP relay settings mirror the Rust connector. A per-connection probe
// does not change discovery intervals or perform a peer lookup.
func (Timers) tcpHealthInterval() time.Duration { return 750 * time.Millisecond }
func (Timers) tcpHealthProbes() uint8           { return 2 }
func (Timers) tcpWriteTimeout() time.Duration   { return 5 * time.Second }
func (Timers) tcpConnectTimeout() time.Duration { return 2 * time.Second }
func (Timers) tcpReconnectDelay() time.Duration { return 200 * time.Millisecond }
func (Timers) tcpQueueSize() int                { return 64 }
func (t Timers) tcpReadTimeout() time.Duration {
	return min(t.DiscoveryKeepaliveInterval, 42*time.Second) + 3*time.Second
}

func (Timers) udpRetryDelay() time.Duration          { return 100 * time.Millisecond }
func (Timers) queryTTL() time.Duration               { return 5 * time.Second }
func (Timers) pendingQueries() int                   { return 512 }
func (Timers) streamStallTimeout() time.Duration     { return 30 * time.Second }
func (Timers) windowProbeInterval() time.Duration    { return 200 * time.Millisecond }
func (Timers) maxWindowProbeInterval() time.Duration { return 2 * time.Second }

// At most eight fast intervals between retries, bounded by the ordinary
// keepalive. Clamp before doubling to handle large custom durations.
func (t Timers) discoveryDelay(previous time.Duration) time.Duration {
	fast, limit := t.DiscoveryFastInterval, t.DiscoveryKeepaliveInterval
	if fast < limit/8 {
		limit = fast * 8
	}
	if previous >= limit-previous {
		return limit
	}
	return min(limit, max(fast, 2*previous))
}

// How long a seed creator waits for another one, and when Windows, which
// cannot lock a directory, treats a staging file as abandoned.
func seedLockAttempts() int        { return 200 }
func seedLockRetry() time.Duration { return 10 * time.Millisecond }
func staleSeedAge() time.Duration  { return time.Minute }
