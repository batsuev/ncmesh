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

// Match the C path scoring API in src/link.c. Keep the 1/16 EWMA in basis points, then
// charge 5 ms per percentage point of unanswered round trips.
type probeLoss uint32

func (loss *probeLoss) observe(received bool) {
	var sample probeLoss
	if !received {
		sample = 10000
	}
	*loss = (15*min(*loss, 10000) + sample) / 16
}

func (loss probeLoss) scoreMS(rtt uint32) uint32 {
	penalty := uint32((min(loss, 10000) + 10) / 20)
	return min(10000, min(10000, rtt)+penalty)
}

func pathWins(active, alternate uint32) bool {
	return uint64(alternate)+8 <= uint64(active) && uint64(alternate)*100 <= uint64(active)*85
}

const (
	pathSampleInterval  = 3 * time.Second
	pathConfirmInterval = 250 * time.Millisecond
)

type measurements struct {
	loss                      map[route]probeLoss
	enabled                   bool
	directCursor, relayCursor int
	relayTurn                 bool
	next, earliest            time.Time
	pair                      [2]pathProbe
	confirming                [2]route
	qualified                 route
	pong                      [2]time.Time
}

// New routes can wake an idle sampler, but each pair consumes both replies
// in the peer's pong budget. Leave pending samples and challenges alone.
func (m *measurements) candidatesChanged() {
	if m.enabled && m.pair[0].nonce == nil && !m.qualified.addr.IsValid() {
		m.next = m.earliest
	}
}

// Probe direct and relayed candidates in turn. Only the score and the
// return-path challenge determine which route will carry application data.
func (m *measurements) nextAlternate(active route, choices []route, directCount int) (route, bool) {
	if m.confirming[0] == active && slices.Contains(choices, m.confirming[1]) {
		return m.confirming[1], true
	}
	m.confirming = [2]route{}
	if len(choices) == 0 {
		return route{}, false
	}
	relay := directCount == 0 || m.relayTurn && directCount < len(choices)
	m.relayTurn = !relay
	paths, cursor := choices[:directCount], &m.directCursor
	if relay {
		paths, cursor = choices[directCount:], &m.relayCursor
	}
	i := *cursor % len(paths)
	*cursor = i + 1
	return paths[i], true
}

func (m *measurements) observe(v pathProbe) uint32 {
	if m.loss == nil {
		m.loss = make(map[route]probeLoss)
	}
	loss := m.loss[v.path]
	loss.observe(v.rtt > 0)
	m.loss[v.path] = loss
	return loss.scoreMS(uint32(v.rtt.Milliseconds()))
}

func (m *measurements) expireRound(now time.Time) {
	if m.pair[0].nonce == nil {
		return
	}
	for _, v := range m.pair {
		if v.rtt > 0 || now.Sub(v.sent) >= 2*time.Second {
			m.observe(v)
		}
	}
	m.pair = [2]pathProbe{}
	m.confirming = [2]route{}
}

func (m *measurements) allowPong(now time.Time) bool {
	if now.Before(m.pong[0]) {
		return false
	}
	m.pong = [2]time.Time{m.pong[1], now.Add(pathConfirmInterval)}
	return true
}

func (e *Endpoint) measure(p *peer, now time.Time) {
	m := &p.samples
	if !m.enabled || now.Before(m.next) || !p.primary.addr.IsValid() {
		return
	}
	m.next = now.Add(pathSampleInterval)
	m.expireRound(now)
	for r := range m.loss {
		if _, present := p.routes[r]; !present && r != p.primary {
			delete(m.loss, r)
		}
	}
	m.qualified = route{}
	var choices []route
	directCount := 0
	for path := range p.routes {
		if path == p.primary || !path.relayed() && (e.noUpgrade || e.relayOnly) {
			continue
		}
		if !path.relayed() {
			directCount++
		}
		choices = append(choices, path)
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
	alt, ok := m.nextAlternate(p.primary, choices, directCount)
	if !ok {
		return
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
	active, alternate := m.observe(a), m.observe(b)
	wins := pathWins(active, alternate)
	m.earliest = now.Add(pathConfirmInterval)
	pair := [2]route{a.path, b.path}
	twice := wins && m.confirming == pair
	m.confirming = [2]route{}
	if twice {
		m.qualified = b.path
		return b.path, true
	}
	if wins {
		m.confirming = pair
		m.next = m.earliest
	}
	return route{}, false
}
