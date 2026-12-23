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
		if a, err := netip.ParseAddr(t.host); err == nil && t.kind == "relay" && !reaches(local, a) {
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

// CommunityRelay describes a candidate untrusted volunteer/community relay address.
type CommunityRelay struct {
	Addr netip.AddrPort
	TCP  bool
}

type communitySubnetBucket struct {
	kind uint8 // 0=loopback port, 1=v4/24, 2=v6/48
	port uint16
	b    [6]byte
}

func subnetBucketFor(ap netip.AddrPort) communitySubnetBucket {
	ip := ap.Addr().Unmap()
	if ip.IsLoopback() {
		return communitySubnetBucket{kind: 0, port: ap.Port()}
	}
	if ip.Is4() {
		o := ip.As4()
		return communitySubnetBucket{kind: 1, b: [6]byte{o[0], o[1], o[2]}}
	}
	o := ip.As16()
	return communitySubnetBucket{kind: 2, b: [6]byte{o[0], o[1], o[2], o[3], o[4], o[5]}}
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

func isNonRoutableSpecialIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	if ip.Is4() {
		o := ip.As4()
		return o[0] == 0 || o == [4]byte{255, 255, 255, 255}
	}
	return false
}

func isGlobalWANIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return !ip.IsLoopback() && !isNonRoutableSpecialIP(ip) && !ip.IsPrivate() && !cgnatPrefix.Contains(ip)
}

// AddCommunityRelays safely admits bounded, subnet-diverse community/volunteer
// relays alongside pinned seed relays without displacing configured seeds.
// Rejects non-global IPs (unless Config.AllowNonGlobalCommunityRelays is set),
// enforces /24 IPv4 and /48 IPv6 subnet diversity, and respects community caps.
// Returns the number of newly admitted relays.
func (e *Endpoint) AddCommunityRelays(candidates []CommunityRelay) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return 0, net.ErrClosed
	}
	added := 0
	local := e.LocalAddr()
	for _, c := range candidates {
		if !c.Addr.IsValid() {
			continue
		}
		ap := netip.AddrPortFrom(c.Addr.Addr().Unmap(), c.Addr.Port())
		if !validEndpoint(ap) || isNonRoutableSpecialIP(ap.Addr()) {
			continue
		}
		if !e.allowNonGlobalCommunityRelays && !isGlobalWANIP(ap.Addr()) {
			continue
		}
		if !c.TCP && !reaches(local, ap.Addr()) {
			continue
		}
		path := route{addr: ap, tcp: c.TCP}
		if e.relays[path] != nil {
			continue
		}
		bucket := subnetBucketFor(ap)
		if c.TCP {
			if len(e.communityTCP) >= e.timers.maxCommunityTCPRelays() ||
				slices.ContainsFunc(e.communityTCP, func(a netip.AddrPort) bool { return subnetBucketFor(a) == bucket }) {
				continue
			}
			e.communityTCP = append(e.communityTCP, ap)
		} else {
			if len(e.communityUDP) >= e.timers.maxCommunityUDPRelays() ||
				slices.ContainsFunc(e.communityUDP, func(a netip.AddrPort) bool { return subnetBucketFor(a) == bucket }) {
				continue
			}
			e.communityUDP = append(e.communityUDP, ap)
		}
		added++
	}
	if added > 0 {
		e.updateRoutes()
	}
	return added, nil
}

// SetCommunityRelays replaces the current community/volunteer relay set with a
// fresh bounded, subnet-diverse list (e.g. as relays go offline or come online)
// without ever displacing configured seed relays. Retires removed community
// relays cleanly and returns the number of active community relays admitted.
func (e *Endpoint) SetCommunityRelays(candidates []CommunityRelay) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return 0, net.ErrClosed
	}
	local := e.LocalAddr()
	pinned := make(map[route]bool)
	for t := range e.names {
		if t.kind == "direct" {
			continue
		}
		ips := e.answers[t.host]
		if a, err := netip.ParseAddr(t.host); err == nil {
			ips = []netip.Addr{a}
		}
		for _, ip := range ips {
			pinned[route{addr: netip.AddrPortFrom(ip.Unmap(), t.port), tcp: t.kind == "tcp"}] = true
		}
	}
	var nextUDP, nextTCP []netip.AddrPort
	for _, c := range candidates {
		if !c.Addr.IsValid() {
			continue
		}
		ap := netip.AddrPortFrom(c.Addr.Addr().Unmap(), c.Addr.Port())
		if !validEndpoint(ap) || isNonRoutableSpecialIP(ap.Addr()) {
			continue
		}
		if !e.allowNonGlobalCommunityRelays && !isGlobalWANIP(ap.Addr()) {
			continue
		}
		if !c.TCP && !reaches(local, ap.Addr()) {
			continue
		}
		if pinned[route{addr: ap, tcp: c.TCP}] {
			continue
		}
		bucket := subnetBucketFor(ap)
		if c.TCP {
			if len(nextTCP) >= e.timers.maxCommunityTCPRelays() ||
				slices.Contains(nextTCP, ap) ||
				slices.ContainsFunc(nextTCP, func(a netip.AddrPort) bool { return subnetBucketFor(a) == bucket }) {
				continue
			}
			nextTCP = append(nextTCP, ap)
		} else {
			if len(nextUDP) >= e.timers.maxCommunityUDPRelays() ||
				slices.Contains(nextUDP, ap) ||
				slices.ContainsFunc(nextUDP, func(a netip.AddrPort) bool { return subnetBucketFor(a) == bucket }) {
				continue
			}
			nextUDP = append(nextUDP, ap)
		}
	}
	e.communityUDP = nextUDP
	e.communityTCP = nextTCP
	e.updateRoutes()
	return len(nextUDP) + len(nextTCP), nil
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
				if !path.tcp && !reaches(e.LocalAddr(), ip) {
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
	for _, ap := range e.communityUDP {
		if !reaches(e.LocalAddr(), ap.Addr()) {
			continue
		}
		path := route{addr: ap, tcp: false}
		if want[path] == nil {
			want[path] = make(map[ID]bool)
		}
		want[path][ID{}] = true
	}
	for _, ap := range e.communityTCP {
		path := route{addr: ap, tcp: true}
		if want[path] == nil {
			want[path] = make(map[ID]bool)
		}
		want[path][ID{}] = true
	}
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
			e.wg.Go(func() { e.trunk(ctx, r) })
		} else {
			e.refresh(r, time.Now())
		}
	}
}
