// Package ncmesh implements encrypted peer-to-peer streams over UDP and relays.
// It uses the R1 wire protocol without a C runtime or an external daemon.
package ncmesh

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// ID is the self-certifying public identity of a peer.
type ID [48]byte

func (id ID) String() string  { return base64.RawURLEncoding.EncodeToString(id[:]) }
func (id ID) Address() string { return "ncmesh://" + id.String() }

// ParseAddress accepts only a bare ncmesh URI, without endpoints or credentials.
func ParseAddress(address string) (ID, error) {
	var id ID
	b, err := base64.RawURLEncoding.Strict().DecodeString(strings.TrimPrefix(address, "ncmesh://"))
	if err != nil || len(b) != len(id) {
		return id, fmt.Errorf("expected ncmesh://<mesh-id>")
	}
	copy(id[:], b)
	if id == (ID{}) || id.Address() != address {
		return ID{}, fmt.Errorf("invalid Mesh address")
	}
	return id, nil
}

func random(n int) []byte        { b := make([]byte, n); rand.Read(b); return b }
func hash(data []byte) []byte    { x := sha512.Sum384(data); return x[:] }
func mac(key, msg []byte) []byte { h := hmac.New(sha512.New384, key); h.Write(msg); return h.Sum(nil) }

// tuple is the R1 transcript encoding E, independent of the protobuf wire format.
func tuple(parts ...[]byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(len(parts)))
	for _, p := range parts {
		b = binary.BigEndian.AppendUint32(b, uint32(len(p)))
		b = append(b, p...)
	}
	return b
}

func derive(secret []byte, label string, context []byte) []byte {
	salt := hash(tuple([]byte("mesh-r1-extract"), context))
	info := tuple([]byte("mesh-r1-expand"), []byte(label), context)
	return mac(mac(salt, secret), append(info, 1))
}

func identity(pk []byte) ID {
	return ID(hash(tuple([]byte("mesh-user-id-v1"), []byte("ML-DSA-65"), pk)))
}

type credentials struct {
	id     ID
	public []byte
	key    *mldsa65.PrivateKey
}

func fromSeed(root []byte) credentials {
	label := []byte("mesh.signing.mldsa65.v1")
	salt := hash(tuple([]byte("mesh-r1-extract"), label))
	seed := mac(mac(salt, root), append(tuple([]byte("mesh-r1-expand"), label), 1))
	defer clear(seed)
	pk, sk := mldsa65.NewKeyFromSeed((*[32]byte)(seed))
	raw := pk.Bytes()
	return credentials{identity(raw), raw, sk}
}

func (c credentials) sign(label string, digest []byte) ([]byte, error) {
	sig := make([]byte, mldsa65.SignatureSize)
	return sig, mldsa65.SignTo(c.key, tuple([]byte(label), digest), []byte("mesh-session-r1"), true, sig)
}

func verify(pk *mldsa65.PublicKey, label string, digest, sig []byte) bool {
	return pk != nil && len(sig) == mldsa65.SignatureSize && mldsa65.Verify(pk, tuple([]byte(label), digest), []byte("mesh-session-r1"), sig)
}

type store struct {
	dir  string
	lock *os.File
}

func openStore(dir, seedDir string) (*store, credentials, error) {
	var zero credentials
	if dir == "" {
		return nil, zero, errors.New("state directory required")
	}
	if err := os.MkdirAll(filepath.Join(dir, "peers"), 0700); err != nil {
		return nil, zero, err
	}
	f, err := os.OpenFile(filepath.Join(dir, ".store.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, zero, err
	}
	if err = lockFile(f); err != nil {
		f.Close()
		return nil, zero, fmt.Errorf("lock Mesh state: %w", err)
	}
	s := &store{dir, f}
	if seedDir == "" {
		seedDir = dir
	}
	if err := os.MkdirAll(seedDir, 0700); err != nil {
		f.Close()
		return nil, zero, err
	}
	seed, err := loadSeed(filepath.Join(seedDir, ".crypto_seed"))
	if err != nil {
		f.Close()
		return nil, zero, err
	}
	defer clear(seed)
	local := fromSeed(seed)
	if err = writeState(filepath.Join(dir, "identity.pub"), local.public); err != nil {
		f.Close()
		return nil, zero, err
	}
	return s, local, nil
}

func loadSeed(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err == nil {
		root := random(32)
		if _, err = f.Write(root); err == nil {
			err = f.Sync()
		}
		closeErr := f.Close()
		if err != nil {
			return nil, err
		}
		if closeErr != nil {
			return nil, closeErr
		}
		return root, syncDir(filepath.Dir(path))
	}
	if !errors.Is(err, os.ErrExist) {
		return nil, err
	}
	stat, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !stat.Mode().IsRegular() || stat.Size() != 32 {
		return nil, errors.New("invalid Mesh seed file")
	}
	f, err = os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	seed := make([]byte, 32)
	_, err = io.ReadFull(f, seed)
	return seed, err
}

// Persist a sequence before sending M1 or answering a verified M1. Use the
// same big-endian counter files as DurableStore, without reserving leases.
func (s *store) advance(id ID, received uint64) (uint64, error) {
	suffix := ".seq"
	if received != 0 {
		suffix = ".floor"
	}
	path := filepath.Join(s.dir, "peers", hex.EncodeToString(id[:])+suffix)
	var old uint64
	b, err := os.ReadFile(path)
	if err == nil {
		if len(b) != 8 {
			return 0, errors.New("invalid handshake counter")
		}
		old = binary.BigEndian.Uint64(b)
	} else if !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	if received != 0 {
		if received < old {
			return 0, errInvalid
		}
		old = received
	}
	if old >= ^uint64(0)-1 {
		return 0, errors.New("handshake counter exhausted")
	}
	next := old + 1
	return next, writeState(path, binary.BigEndian.AppendUint64(nil, next))
}

func writeState(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".mesh-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	return syncDir(dir)
}

func initiator(local, remote ID) bool { return bytes.Compare(local[:], remote[:]) < 0 }
