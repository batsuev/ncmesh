package ncmesh

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"
)

// ShareableAddress optionally includes bootstrap endpoints. Address always
// returns just the ncmesh URI and ID.
func (e *Endpoint) ShareableAddress(includeEndpoints bool) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.share(includeEndpoints, nil)
}

func (e *Endpoint) share(include bool, share []byte) string {
	address := e.Address()
	if share != nil {
		address = "ncmesh://" + base64.RawURLEncoding.EncodeToString(share)
	}
	var params []string
	if include {
		for t := range e.names {
			params = append(params, t.kind+"="+t.String())
		}
		if !e.relayOnly {
			for _, ap := range e.localHints() {
				params = append(params, "direct="+ap.String())
			}
		}
	}
	if len(params) > 0 {
		sort.Strings(params)
		address += "?" + strings.Join(params, "&")
	}
	if e.name != "" {
		address += "#" + url.PathEscape(e.name)
	}
	return address
}

type destination struct {
	contact *contact
	id      ID
	targets targets
	secret  []byte
	name    string
}

func parseDestination(address string, direct []string) (destination, error) {
	var d destination
	raw, fragment, _ := strings.Cut(strings.TrimSpace(address), "#")
	base, query, _ := strings.Cut(raw, "?")
	authority, relay, at := strings.Cut(strings.TrimRight(base, "/"), "@")
	id := strings.TrimPrefix(authority, "ncmesh://")
	var err error
	if len(id) == shareChars {
		if err = d.readShare(id); err != nil {
			return d, err
		}
	} else {
		if len(id) > 96 {
			return d, errors.New("invalid peer ID")
		}
		buf, err := base64.RawURLEncoding.Strict().DecodeString(id)
		if len(id) == 96 {
			buf, err = hex.DecodeString(id)
		}
		if err != nil || len(buf) != 48 || ID(buf) == (ID{}) {
			return d, errors.New("invalid peer ID")
		}
		d.id = ID(buf)
	}
	d.targets = targets{}
	if at {
		if err = d.targets.add(relay, "relay"); err != nil {
			return d, err
		}
	}
	for _, addr := range direct {
		if err = d.targets.add(addr, "direct"); err != nil {
			return d, err
		}
	}
	for _, pair := range strings.Split(query, "&") {
		if pair == "" {
			continue
		}
		k, v, ok := strings.Cut(pair, "=")
		if !ok {
			return d, errors.New("malformed peer address")
		}
		switch k {
		case "relay", "tcp", "direct":
			if err = d.targets.add(v, k); err != nil {
				return d, err
			}
		default:
			return d, errors.New("unknown peer address parameter")
		}
	}
	if fragment != "" {
		d.name, _ = url.PathUnescape(fragment)
	}
	return d, nil
}

type invite struct {
	until time.Time
	once  bool
}

// CreateInvite authorizes a new peer until expiry. A single-use invite is
// consumed only after authentication. Treat the returned URI as a secret.
func (e *Endpoint) CreateInvite(ttl time.Duration, singleUse, includeEndpoints bool) (string, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return "", net.ErrClosed
	}
	e.expireInvite(time.Now())
	if ttl <= 0 || e.activeInvite != nil {
		return "", errors.New("invalid lifetime or private address already active")
	}
	raw := privateAddress(e.local.public, e.local.dk.EncapsulationKey().Bytes())
	defer clear(raw)
	e.activeInvite = &invite{until: time.Now().Add(ttl), once: singleUse}
	return e.share(includeEndpoints, raw), nil
}

func (e *Endpoint) expireInvite(now time.Time) {
	if v := e.activeInvite; v != nil && !now.Before(v.until) {
		e.activeInvite = nil
	}
}

// Addresses advertised by another machine must not direct local probes
// towards link-local services, or loopback from a non-loopback source.
func safeHint(ap, from netip.AddrPort, relay bool) bool {
	a := ap.Addr().Unmap()
	if !validEndpoint(ap) || a.IsLinkLocalUnicast() || a.Is4() && (a.As4()[0] == 0 || a.As4() == [4]byte{255, 255, 255, 255}) || a.IsLoopback() && !from.Addr().IsLoopback() {
		return false
	}
	private := func(ip netip.Addr) bool {
		return ip.IsLoopback() || ip.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(ip)
	}
	return !relay || !private(a) || private(from.Addr())
}

func (e *Endpoint) localHints() []netip.AddrPort {
	addr := e.LocalAddr()
	if validEndpoint(addr) {
		return []netip.AddrPort{addr}
	}
	var out []netip.AddrPort
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		prefix, err := netip.ParsePrefix(a.String())
		ip := prefix.Addr().Unmap()
		if err == nil && ip.Is4() == addr.Addr().Is4() && ip.IsGlobalUnicast() {
			out = append(out, netip.AddrPortFrom(ip, addr.Port()))
			if len(out) == 8 {
				break
			}
		}
	}
	return out
}
