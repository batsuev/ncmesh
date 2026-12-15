package ncmesh

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// PeerConfig pins a public key and optional bootstrap addresses.
type PeerConfig struct {
	PublicKey []byte
	Name      string
	Direct    []string
}

func (e *Endpoint) PublicKey() []byte { return bytes.Clone(e.local.public) }

func (e *Endpoint) configurePeers(c Config) error {
	for _, id := range c.AllowPeers {
		if e.peerFor(id, true) == nil {
			return errors.New("invalid peer allow list")
		}
	}
	pin := func(cfg PeerConfig) (*peer, error) {
		key := new(mldsa65.PublicKey)
		if key.UnmarshalBinary(cfg.PublicKey) != nil {
			return nil, errors.New("invalid peer public key")
		}
		p := e.peerFor(identity(cfg.PublicKey), true)
		if p == nil {
			return nil, errors.New("invalid peer or too many peers")
		}
		p.key = key
		p.auto = !c.DisableAutoConnect
		p.name = cfg.Name
		if !e.relayOnly {
			for _, spec := range cfg.Direct {
				if err := p.targets.add(spec, "direct"); err != nil {
					return nil, err
				}
			}
		}
		return p, nil
	}
	for _, cfg := range c.Peers {
		if _, err := pin(cfg); err != nil {
			return err
		}
	}
	if !c.IgnoreSavedPeers {
		files, err := os.ReadDir(filepath.Join(e.store.dir, "peers"))
		if err != nil {
			return err
		}
		for _, f := range files {
			if !strings.HasSuffix(f.Name(), ".pub") {
				continue
			}
			raw, err := hex.DecodeString(strings.TrimSuffix(f.Name(), ".pub"))
			if err != nil || len(raw) != 48 {
				continue
			}
			if p := e.peers[ID(raw)]; p != nil && p.key != nil {
				continue
			}
			if e.peers[ID(raw)] == nil && len(e.peers) >= e.maxPeers {
				continue
			}
			path := filepath.Join(e.store.dir, "peers", f.Name())
			pub, err := os.ReadFile(path)
			if err != nil || identity(pub) != ID(raw) {
				return errors.New("invalid stored peer key")
			}
			p, err := pin(PeerConfig{PublicKey: pub})
			if err != nil {
				return err
			}
			p.saved = true
			meta, _ := os.ReadFile(strings.TrimSuffix(path, ".pub") + ".meta")
			for _, line := range strings.Split(string(meta), "\n") {
				kind, val, _ := strings.Cut(line, "=")
				switch kind {
				case "name":
					p.name = val
				case "relay", "tcp", "direct":
					if kind != "direct" || !e.relayOnly {
						_ = p.targets.add(val, kind)
					}
				}
			}
		}
	}
	for _, address := range c.PeerAddresses {
		d, err := parseDestination(address, nil)
		if err != nil {
			return err
		}
		p := e.peerFor(d.id, true)
		if p == nil {
			return errors.New("invalid peer address or too many peers")
		}
		p.apply(d, e.relayOnly)
		p.auto = !c.DisableAutoConnect
	}
	for _, p := range e.peers {
		if p.err != nil {
			return p.err
		}
	}
	return nil
}

func (p *peer) apply(d destination, relayOnly bool) {
	if d.name != "" {
		p.name = d.name
	}
	if len(d.secret) > 0 {
		p.outbound = d.secret
		p.nonce = random(16)
	}
	for t := range d.targets {
		if t.kind == "direct" {
			for old := range p.targets {
				if old.kind == "direct" {
					delete(p.targets, old)
				}
			}
			break
		}
	}
	for t := range d.targets {
		if t.kind != "direct" || !relayOnly {
			p.targets[t] = true
		}
	}
}

// Admission is provisional until the peer proves possession of its signing
// key and completes R1. A captured enrollment push cannot consume an invite.
func (e *Endpoint) commitPeer(p *peer) bool {
	if inv := p.invite; inv != nil {
		if !e.invites[inv] || !time.Now().Before(inv.until) {
			return false
		}
		if inv.once {
			delete(e.invites, inv)
			clear(inv.secret)
		}
		p.invite = nil
	}
	clear(p.outbound)
	p.outbound = nil
	p.push, p.parts = [2][]byte{}, [2][]byte{}
	p.pinned = true
	if p.saved {
		return true
	}
	dir := filepath.Join(e.store.dir, "peers")
	path := filepath.Join(dir, hex.EncodeToString(p.id[:]))
	if !e.noSave {
		var meta strings.Builder
		name := strings.NewReplacer("\n", "", "\r", "").Replace(p.name)
		if name != "" {
			meta.WriteString("name=" + name + "\n")
		}
		for t := range p.targets {
			// Preserve only explicit literals in the Rust metadata format.
			if _, err := netip.ParseAddr(t.host); err == nil {
				meta.WriteString(t.kind + "=" + t.String() + "\n")
			}
		}
		if meta.Len() > 0 {
			p.err = writeState(path+".meta", []byte(meta.String()))
		}
		if p.err == nil {
			p.err = writeState(path+".pub", p.key.Bytes())
		}
		if p.err != nil {
			e.signal()
			return false
		}
	}
	p.saved = true
	return true
}

func (s *store) loadFloor(id ID) (uint64, error) {
	b, err := os.ReadFile(filepath.Join(s.dir, "peers", hex.EncodeToString(id[:])+".floor"))
	if os.IsNotExist(err) {
		return 1, nil
	}
	if err != nil || len(b) != 8 {
		return 0, errors.New("invalid persisted replay floor")
	}
	return max(1, binary.BigEndian.Uint64(b)), nil
}
