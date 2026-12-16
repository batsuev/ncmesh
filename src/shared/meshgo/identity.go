// Package ncmesh implements encrypted peer-to-peer streams over UDP and relays.
// It uses the R2 wire protocol without a C runtime or an external daemon.
package ncmesh

import (
	"bytes"
	"crypto/hmac"
	"crypto/mlkem"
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
	"regexp"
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

// tuple is the R2 transcript encoding E, independent of the protobuf wire format.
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
	dk     *mlkem.DecapsulationKey768
	auth   []byte
}

func fromSeed(root []byte) credentials {
	label := []byte("mesh.signing.mldsa65.v1")
	salt := hash(tuple([]byte("mesh-r1-extract"), label))
	seed := mac(mac(salt, root), append(tuple([]byte("mesh-r1-expand"), label), 1))
	defer clear(seed)
	pk, sk := mldsa65.NewKeyFromSeed((*[32]byte)(seed))
	raw := pk.Bytes()
	mac512 := hmac.New(sha512.New, root)
	mac512.Write([]byte("mesh.encryption.mlkem768.v1"))
	kemSeed := mac512.Sum(nil)
	defer clear(kemSeed)
	dk, err := mlkem.NewDecapsulationKey768(kemSeed)
	if err != nil {
		panic("fixed ML-KEM seed length")
	}
	share := privateAddress(raw, dk.EncapsulationKey().Bytes())
	defer clear(share)
	return credentials{identity(raw), raw, sk, dk, credential(share)}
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

type directoryKind uint8

const (
	ownedDir directoryKind = iota
	externalDir
)

func openStore(dir, seedDir string) (*store, credentials, error) {
	var zero credentials
	if dir == "" {
		return nil, zero, errors.New("state directory required")
	}
	if err := ensureDir(dir, ownedDir); err != nil {
		return nil, zero, err
	}
	if err := ensureDir(filepath.Join(dir, "peers"), ownedDir); err != nil {
		return nil, zero, err
	}
	f, err := openRegular(filepath.Join(dir, ".store.lock"), os.O_CREATE|os.O_RDWR)
	if err != nil {
		return nil, zero, err
	}
	if err = lockFile(f); err != nil {
		f.Close()
		return nil, zero, fmt.Errorf("lock Mesh state: %w", err)
	}
	// The store lock excludes every other writer of these directories. Other
	// stores may still stage a shared seed here, so leave those files.
	for _, d := range []string{dir, filepath.Join(dir, "peers")} {
		removeStaged(d, func(name string) bool { return stagedFile.MatchString(name) && !stagedSeed.MatchString(name) })
	}
	s := &store{dir, f}
	if seedDir == "" {
		seedDir = dir
	}
	if seedDir != dir {
		if err := ensureDir(seedDir, externalDir); err != nil {
			f.Close()
			return nil, zero, err
		}
	}
	removeStaleSeeds(seedDir)
	seed, err := loadSeed(filepath.Join(seedDir, ".crypto_seed"), dir)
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

func openRegular(path string, flags int) (*os.File, error) {
	f, err := openNoFollow(path, flags)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		f.Close()
		if err != nil {
			return nil, err
		}
		return nil, errors.New("expected a regular state file")
	}
	return f, nil
}

func loadSeed(path, stateDir string) ([]byte, error) {
	f, err := openRegular(path, os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		// Avoid replacing the identity of a signing-only store.
		if _, statErr := os.Lstat(filepath.Join(stateDir, "identity.seed")); statErr == nil {
			return nil, errors.New("a standalone signing seed is not a two-key identity")
		} else if !errors.Is(statErr, os.ErrNotExist) {
			return nil, statErr
		}
		if err = publishSeed(path); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		f, err = openRegular(path, os.O_RDONLY)
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if stat.Size() != 32 {
		return nil, errors.New("invalid Mesh seed file")
	}
	seed := make([]byte, 32)
	if _, err := io.ReadFull(f, seed); err != nil {
		clear(seed)
		return nil, err
	}
	return seed, nil
}

// Staging names used by this package and DurableStore. Both use the same one
// for seeds, so either can clean up after the other.
var (
	stagedFile = regexp.MustCompile(`^\.(mesh-[0-9a-fA-F]+|.+\.[0-9a-fA-F]{16})\.tmp$`)
	stagedSeed = regexp.MustCompile(`^\.\.crypto_seed\.[0-9a-fA-F]{16}\.tmp$`)
)

// Remove files left by a crash. The caller must know that no live writer owns
// a match. Failure is harmless and must not stop the store from opening.
func removeStaged(dir string, stale func(string) bool) {
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.Type().IsRegular() && stale(e.Name()) {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

func createSeedTemp(dir string) (*os.File, error) {
	name := filepath.Join(dir, "..crypto_seed."+hex.EncodeToString(random(8))+".tmp")
	return openNoFollow(name, os.O_CREATE|os.O_EXCL|os.O_RDWR)
}

// Publish only a complete file. Another store sharing this directory may
// already have won, in which case every caller loads the winning seed.
func publishSeed(path string) error {
	root := random(32)
	defer clear(root)
	if handled, err := publishUnnamed(path, root); handled {
		return err
	}
	return stageSeed(path, root, publishNoReplace)
}

// Hold the directory lock while the named file exists, so that cleanup by
// another store cannot remove it before publication.
func stageSeed(path string, root []byte, publish func(from, to string, locked bool) error) error {
	dir := filepath.Dir(path)
	unlock, locked := lockSeedDir(dir, seedLockAttempts())
	defer unlock()
	f, err := createSeedTemp(dir)
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(root); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = publish(f.Name(), path, locked); err != nil {
		return err
	}
	if err = os.Remove(f.Name()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDir(dir)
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
	f, err := createPrivateTemp(dir)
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
