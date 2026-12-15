package ncmesh

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// User-supplied names and wire-provided addresses have separate lifetimes.
// A DNS update replaces a whole set, preserving shared routes until the last
// reference disappears. Never persist DNS answers.
type target struct {
	host string
	port uint16
	kind string // relay, tcp or direct
}

type targets map[target]bool

func (t target) String() string { return net.JoinHostPort(t.host, strconv.Itoa(int(t.port))) }

func (set targets) add(raw, kind string) error {
	raw = strings.TrimSpace(raw)
	if kind == "relay" {
		if strings.HasPrefix(raw, "tcp://") {
			kind = "tcp"
		} else {
			raw = strings.TrimPrefix(raw, "udp://")
		}
	}
	if kind == "tcp" {
		raw = strings.TrimPrefix(raw, "tcp://")
	}
	host, service, err := net.SplitHostPort(raw)
	port, bad := strconv.ParseUint(service, 10, 16)
	invalid := errors.New("expected a hostname or IP with a nonzero port")
	if err != nil || bad != nil || port == 0 || len(host) > 254 {
		return invalid
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		if !validEndpoint(netip.AddrPortFrom(ip.Unmap(), uint16(port))) {
			return invalid
		}
		host = ip.Unmap().String()
	} else {
		host = strings.ToLower(host)
		if strings.Trim(host, ".0123456789") == "" {
			return invalid
		}
		for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
			if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
				return invalid
			}
			for _, c := range label {
				if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
					return invalid
				}
			}
		}
	}
	set[target{host, uint16(port), kind}] = true
	return nil
}

func relayNames(udp, tcp []string, local netip.AddrPort) (targets, error) {
	names := targets{}
	for kind, list := range map[string][]string{"relay": udp, "tcp": tcp} {
		for _, raw := range list {
			if err := names.add(raw, kind); err != nil {
				return nil, err
			}
		}
	}
	for t := range names {
		if a, err := netip.ParseAddr(t.host); err == nil && t.kind == "relay" && a.Is4() != local.Addr().Is4() {
			return nil, errors.New("UDP relay and listener use different address families")
		}
	}
	return names, nil
}

// SetRelays replaces the endpoint-wide bootstrap set while connections are live.
// Peer-specific relays learned through addresses remain scoped to those peers.
func (e *Endpoint) SetRelays(udp, tcp []string) error {
	names, err := relayNames(udp, tcp, e.LocalAddr())
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return net.ErrClosed
	}
	e.names = names
	e.reconfigure()
	return nil
}

// AddRelay registers a single UDP or TCP relay without replacing existing entries.
func (e *Endpoint) AddRelay(address string, tcp bool) error {
	udp, tr := []string{address}, []string{}
	if tcp {
		udp, tr = tr, udp
	}
	names, err := relayNames(udp, tr, e.LocalAddr())
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return net.ErrClosed
	}
	for t := range names {
		e.names[t] = true
	}
	e.reconfigure()
	return nil
}

func (e *Endpoint) reconfigure() {
	wanted := map[string]bool{}
	track := func(set targets) {
		for t := range set {
			if _, err := netip.ParseAddr(t.host); err != nil {
				wanted[t.host] = true
			}
		}
	}
	track(e.names)
	for _, p := range e.peers {
		track(p.targets)
	}
	for host := range e.answers {
		if !wanted[host] {
			delete(e.answers, host)
		}
	}
	for host := range wanted {
		if _, ok := e.answers[host]; !ok {
			e.answers[host] = nil
			select {
			case e.dnsWake <- struct{}{}:
			default:
			}
		}
	}
	e.updateRoutes()
}

func (e *Endpoint) resolve() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-e.ctx.Done():
			return
		case <-e.dnsWake:
		case <-ticker.C:
		}
		e.mu.Lock()
		var hosts []string
		for host := range e.answers {
			hosts = append(hosts, host)
		}
		e.mu.Unlock()
		batch := make([][]netip.Addr, len(hosts))
		var wg sync.WaitGroup
		work := make(chan int, len(hosts))
		for i := range hosts {
			work <- i
		}
		close(work)
		for range min(len(hosts), 8) {
			wg.Go(func() {
				for i := range work {
					ctx, cancel := context.WithTimeout(e.ctx, 5*time.Second)
					ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", hosts[i])
					cancel()
					if err == nil {
						batch[i] = ips
					}
				}
			})
		}
		wg.Wait()
		e.mu.Lock()
		if !e.closed {
			for i, host := range hosts {
				e.applyAnswers(host, batch[i])
			}
			e.updateRoutes()
		}
		e.mu.Unlock()
	}
}

func (e *Endpoint) applyAnswers(host string, answers []netip.Addr) {
	if _, tracked := e.answers[host]; !tracked {
		return
	}
	var valid []netip.Addr
	for _, a := range answers {
		if validEndpoint(netip.AddrPortFrom(a.Unmap(), 1)) {
			valid = append(valid, a.Unmap())
		}
	}
	if len(valid) > 0 {
		slices.SortFunc(valid, netip.Addr.Compare)
		e.answers[host] = slices.Compact(valid)
	}
}

func (p *peer) retireRoute(path route) {
	delete(p.routes, path)
	delete(p.rtt, path)
	delete(p.challenges, path)
	if p.primary == path {
		p.lastHeard = time.Time{}
		p.primary = route{}
	}
	if p.hs != nil && p.hs.path == path {
		p.hs = nil
		p.pending = nil
	}
}

func (e *Endpoint) updateRoutes() {
	want := make(map[route]map[ID]bool)
	collect := func(id ID, set targets) map[route]bool {
		direct := map[route]bool{}
		for t := range set {
			ips := e.answers[t.host]
			if a, err := netip.ParseAddr(t.host); err == nil {
				ips = []netip.Addr{a}
			}
			for _, ip := range ips {
				path := route{addr: netip.AddrPortFrom(ip, t.port), tcp: t.kind == "tcp"}
				if !path.tcp && ip.Is4() != e.LocalAddr().Addr().Is4() {
					continue
				}
				if t.kind == "direct" {
					if !e.relayOnly {
						direct[path] = true
					}
					continue
				}
				if want[path] == nil {
					want[path] = make(map[ID]bool)
				}
				want[path][id] = true
			}
		}
		return direct
	}
	collect(ID{}, e.names)
	for id, p := range e.peers {
		direct := collect(id, p.targets)
		collect(id, p.learned)
		for r := range p.resolved {
			if !direct[r] {
				p.retireRoute(r)
			}
		}
		for r := range direct {
			p.routes[r] = time.Time{}
			if !p.resolved[r] {
				p.samples.candidatesChanged()
				if p.current.valid() {
					e.challenge(p, r)
				} else if p.waiters > 0 || p.auto {
					e.sendProbe(p, r)
				}
			}
		}
		p.resolved = direct
	}
	for path, r := range e.relays {
		scope := want[path]
		for id, p := range e.peers {
			if scope[ID{}] || scope[id] {
				continue
			}
			for rr := range p.routes {
				if rr.relayed() && rr.addr == path.addr && rr.tcp == path.tcp {
					p.retireRoute(rr)
				}
			}
		}
		if scope == nil {
			r.cancel()
			delete(e.relays, path)
		} else {
			r.scope = scope
		}
	}
	for path, scope := range want {
		if e.relays[path] != nil {
			continue
		}
		ctx, cancel := context.WithCancel(e.ctx)
		r := &relay{route: path, scope: scope, pending: make(map[[16]byte]lookup), cancel: cancel}
		e.relays[path] = r
		if path.tcp {
			r.out = make(chan []byte, 64)
			e.wg.Go(func() { e.trunk(ctx, r) })
		}
		e.refresh(r, time.Now())
	}
}
