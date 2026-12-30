package ncmesh

import (
	"errors"
	"time"
)

// Timers accepts per-endpoint overrides. Zero selects the default.
type Timers struct {
	TickInterval, DiscoveryFastInterval, DiscoveryKeepaliveInterval  time.Duration
	DirectKeepaliveInterval, DirectDeadTimeout, UpgradeRetryInterval time.Duration
	// PeerTimeout ends a session, and its streams, after this much silence.
	// Pings must go unanswered for at least half of it.
	PeerTimeout time.Duration
	// DuplicateGuard protects an active session from a fresh M1 handshake
	// arriving on a different path (e.g. a cloned container or duplicate seed).
	DuplicateGuard time.Duration
	// AuthWaitRetry is the default retry interval advertised in WAITING_AUTH
	// replies when AllowPeer omits an explicit retry duration (defaults to 2s).
	AuthWaitRetry time.Duration
}

func (t *Timers) defaults() error {
	for field, value := range map[*time.Duration]time.Duration{
		&t.TickInterval:               20 * time.Millisecond,
		&t.DiscoveryFastInterval:      400 * time.Millisecond,
		&t.DiscoveryKeepaliveInterval: 10 * time.Second,
		&t.DirectKeepaliveInterval:    2 * time.Second,
		&t.DirectDeadTimeout:          3 * time.Second,
		&t.PeerTimeout:                10 * time.Second,
		&t.DuplicateGuard:             2500 * time.Millisecond,
		&t.UpgradeRetryInterval:       30 * time.Second,
		&t.AuthWaitRetry:              2 * time.Second,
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

// Peer pings mirror the Rust Liveness settings.
func (t Timers) pingInterval() time.Duration {
	return min(t.DirectKeepaliveInterval, t.DirectDeadTimeout/2)
}
func (Timers) pingRetry() time.Duration { return 250 * time.Millisecond }
func (Timers) minPings() int            { return 3 }
func (t Timers) unansweredTimeout() time.Duration {
	return max(t.PeerTimeout-t.pingInterval(), t.PeerTimeout/2)
}

func (Timers) udpRetryDelay() time.Duration          { return 100 * time.Millisecond }
func (Timers) queryTTL() time.Duration               { return 5 * time.Second }
func (Timers) pendingQueries() int                   { return 512 }
func (Timers) maxCommunityUDPRelays() int            { return 4 }
func (Timers) maxCommunityTCPRelays() int            { return 2 }
func (Timers) maxHintCommunityRelays() int           { return 2 }
func (Timers) maxCommunityCatalog() int              { return 128 }
func (Timers) communityCatalogTTL() time.Duration    { return 5 * time.Minute }
func (Timers) communityDirectoryPoll() time.Duration { return time.Minute }
func (Timers) communityDirectoryRetry() time.Duration {
	return 3 * time.Second
}
func (Timers) communityExploreInterval() time.Duration { return 30 * time.Second }
func (Timers) communityProbeBatch() int                { return 16 }
func (Timers) communityProbeTimeout() time.Duration    { return 2 * time.Second }
func (Timers) acceptBacklog() int                      { return 64 }
func (Timers) streamStallTimeout() time.Duration       { return 30 * time.Second }
func (Timers) windowProbeInterval() time.Duration      { return 200 * time.Millisecond }
func (Timers) maxWindowProbeInterval() time.Duration   { return 2 * time.Second }
func (Timers) authWaitMinRetry() time.Duration         { return 200 * time.Millisecond }
func (Timers) authWaitMaxRetry() time.Duration         { return 60 * time.Second }
func (Timers) authWaitMaxTracked() int                 { return 1024 }
func (Timers) authWaitReplyCooldown() time.Duration    { return 200 * time.Millisecond }

func (t Timers) clampAuthWait(d time.Duration) time.Duration {
	if d <= 0 {
		d = t.AuthWaitRetry
	}
	if d < t.authWaitMinRetry() {
		return t.authWaitMinRetry()
	}
	if d > t.authWaitMaxRetry() {
		return t.authWaitMaxRetry()
	}
	return d
}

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
