package ncmesh

import (
	"bytes"
	"slices"
	"time"

	w "github.com/norma-core/ncmesh/src/shared/meshgo/internal/wire"
)

// Compare paired, end-to-end samples. A warm alternate must win twice and
// pass a fresh return-path challenge before carrying application writes.
type pathProbe struct {
	path  route
	nonce []byte
	sent  time.Time
	rtt   time.Duration
}

type measurements struct {
	enabled               bool
	cursor                int
	next                  time.Time
	pair                  [2]pathProbe
	confirming, qualified route
	pong                  [2]time.Time
}

func (m *measurements) allowPong(now time.Time) bool {
	if now.Before(m.pong[0]) {
		return false
	}
	m.pong = [2]time.Time{m.pong[1], now.Add(250 * time.Millisecond)}
	return true
}

func (e *Endpoint) measure(p *peer, now time.Time) {
	m := &p.samples
	if !m.enabled || now.Before(m.next) || !p.primary.addr.IsValid() {
		return
	}
	m.next = now.Add(3 * time.Second)
	if m.pair[0].nonce != nil {
		m.confirming = route{}
	}
	m.pair = [2]pathProbe{}
	m.qualified = route{}
	var choices []route
	for path := range p.routes {
		if path == p.primary || !path.relayed() && (e.noUpgrade || e.relayOnly) {
			continue
		}
		choices = append(choices, path)
	}
	if len(choices) == 0 {
		m.confirming = route{}
		return
	}
	// Stable rotation avoids starving candidates when several relays share an IP.
	slices.SortFunc(choices, func(a, b route) int {
		if a.relayed() != b.relayed() {
			if a.relayed() {
				return 1
			}
			return -1
		}
		if a.tcp != b.tcp {
			if a.tcp {
				return 1
			}
			return -1
		}
		if c := a.addr.Compare(b.addr); c != 0 {
			return c
		}
		return bytes.Compare(a.circuit[:], b.circuit[:])
	})
	alt := choices[m.cursor%len(choices)]
	if slices.Contains(choices, m.confirming) {
		alt = m.confirming
	} else {
		m.cursor++
	}
	for i, path := range []route{p.primary, alt} {
		sample := &w.PathSample{Channel: w.Channel_CHANNEL_PATH_PING, Nonce: random(16)}
		m.pair[i] = pathProbe{path: path, nonce: sample.Nonce, sent: time.Now()}
		e.transmit(path, p.current.seal(w.RecordType_RECORD_DATA, sample.Marshal()))
	}
}

func (m *measurements) echo(path route, nonce []byte, now time.Time) (route, bool) {
	for i := range m.pair {
		v := &m.pair[i]
		elapsed := now.Sub(v.sent)
		if path == v.path && len(nonce) == 16 && bytes.Equal(nonce, v.nonce) && v.rtt == 0 && elapsed >= 0 && elapsed < 2*time.Second {
			v.rtt = max(time.Nanosecond, elapsed)
		}
	}
	a, b := m.pair[0], m.pair[1]
	if a.rtt == 0 || b.rtt == 0 {
		return route{}, false
	}
	m.pair = [2]pathProbe{}
	prefer := a.path.relayed() && (!b.path.relayed() || a.path.tcp && !b.path.tcp)
	wins := b.rtt+8*time.Millisecond <= a.rtt && b.rtt*100 <= a.rtt*85 || prefer && b.rtt <= a.rtt+time.Millisecond
	twice := wins && m.confirming == b.path
	m.confirming = route{}
	if twice {
		m.qualified = b.path
		return b.path, true
	}
	if wins {
		m.confirming = b.path
		m.next = now.Add(250 * time.Millisecond)
	}
	return route{}, false
}
