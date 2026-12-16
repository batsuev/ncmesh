package ncmesh

import (
	"bytes"
	"crypto/hmac"
	"crypto/mlkem"
	"encoding/base64"
	"errors"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	w "github.com/norma-core/ncmesh/src/shared/meshgo/internal/wire"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	shareVersion  = 1
	shareSize     = mldsa65.PublicKeySize + mlkem.EncapsulationKeySize768 + 11
	shareChars    = shareSize * 4 / 3
	pinSize       = mldsa65.PublicKeySize + mlkem.EncapsulationKeySize768
	introParts    = 5
	firstSealed   = w.SealedPart_SEALED_PART_1
	introPartSize = (mlkem.CiphertextSize768 + pinSize + chacha20poly1305.Overhead) / introParts
)

type contact struct {
	verify *mldsa65.PublicKey
	ek     *mlkem.EncapsulationKey768
}

func privateAddress(verify, ek []byte) []byte {
	content := (&w.ContactKeys{VerificationKey: verify, EncapsulationKey: ek}).Marshal()
	defer clear(content)
	return (&w.PrivateAddress{Version: shareVersion, Content: content}).Marshal()
}

func credential(raw []byte) []byte {
	digest := mac([]byte("mesh-contact-v1"), raw)
	defer clear(digest)
	return bytes.Clone(digest[:32])
}

func (d *destination) readShare(encoded string) error {
	invalid := errors.New("invalid private address")
	if len(encoded) != shareChars {
		return invalid
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	defer clear(raw)
	if err != nil || len(raw) != shareSize {
		return invalid
	}
	outer, ok := decode(raw, w.NewPrivateAddressReader())
	if !ok || outer.Version != shareVersion {
		return invalid
	}
	keys, ok := decode(outer.Content, w.NewContactKeysReader())
	if !ok || len(keys.VerificationKey) != mldsa65.PublicKeySize || len(keys.EncapsulationKey) != mlkem.EncapsulationKeySize768 ||
		bytes.Equal(keys.VerificationKey, make([]byte, mldsa65.PublicKeySize)) || bytes.Equal(keys.EncapsulationKey, make([]byte, mlkem.EncapsulationKeySize768)) {
		return invalid
	}
	vk := new(mldsa65.PublicKey)
	ek, err := mlkem.NewEncapsulationKey768(keys.EncapsulationKey)
	if err != nil || vk.UnmarshalBinary(keys.VerificationKey) != nil {
		return invalid
	}
	d.id = identity(keys.VerificationKey)
	d.contact = &contact{vk, ek}
	d.secret = credential(raw)
	return nil
}

func introContext(nonce []byte, sender, target ID) []byte {
	b := append(bytes.Clone(nonce), sender[:]...)
	return append(b, target[:]...)
}

// One ChaCha20-Poly1305 record per fresh ML-KEM shared key. Retries reuse
// the sealed message. Bind the KEM ciphertext to both IDs and the nonce.
func introKey(ss, aad []byte) []byte {
	prk := mac(hash(aad), ss)
	defer clear(prk)
	digest := mac(prk, []byte("mesh-introduction-key-v1\x01"))
	defer clear(digest)
	return bytes.Clone(digest[:chacha20poly1305.KeySize])
}

func (c *contact) seal(nonce []byte, sender, target ID, pk []byte) []byte {
	ss, ct := c.ek.Encapsulate()
	defer clear(ss)
	aad := append(introContext(nonce, sender, target), ct...)
	key := introKey(ss, aad)
	defer clear(key)
	aead, _ := chacha20poly1305.New(key)
	return aead.Seal(ct, make([]byte, aead.NonceSize()), pk, aad)
}

func parsePin(raw []byte) (*contact, error) {
	if len(raw) != pinSize {
		return nil, errContactRequired
	}
	vk := new(mldsa65.PublicKey)
	ek, err := mlkem.NewEncapsulationKey768(raw[mldsa65.PublicKeySize:])
	if err != nil || vk.UnmarshalBinary(raw[:mldsa65.PublicKeySize]) != nil || bytes.Equal(raw[mldsa65.PublicKeySize:], make([]byte, mlkem.EncapsulationKeySize768)) {
		return nil, errInvalid
	}
	return &contact{vk, ek}, nil
}

func (i *credentials) open(nonce []byte, sender, target ID, box []byte) *contact {
	if len(box) != introPartSize*introParts || i.dk == nil {
		return nil
	}
	ct := box[:mlkem.CiphertextSize768]
	ss, err := i.dk.Decapsulate(ct)
	if err != nil {
		return nil
	}
	defer clear(ss)
	aad := append(introContext(nonce, sender, target), ct...)
	key := introKey(ss, aad)
	defer clear(key)
	aead, _ := chacha20poly1305.New(key)
	pk, err := aead.Open(nil, make([]byte, aead.NonceSize()), box[len(ct):], aad)
	defer clear(pk)
	if err != nil || len(pk) != pinSize || identity(pk[:mldsa65.PublicKeySize]) != sender {
		return nil
	}
	keys, _ := parsePin(pk)
	return keys
}

func sealedTag(secret []byte, v *w.EnrollPush, target ID) []byte {
	ctx := introContext(v.Nonce, ID(v.Sender), target)
	ctx = append(ctx, byte(v.Part-firstSealed))
	return mac(secret, append(ctx, v.Chunk...))
}

func (e *Endpoint) receiveSealed(r route, v *w.EnrollPush) {
	if v.Part < firstSealed || v.Part >= firstSealed+introParts || len(v.Chunk) != introPartSize || len(v.Tag) != 48 {
		return
	}
	if !hmac.Equal(v.Tag, sealedTag(e.local.auth, v, e.ID())) {
		return
	}
	var matched *invite
	known := e.peers[ID(v.Sender)]
	if known == nil || !known.pinned || known.ek == nil {
		matched = e.activeInvite
		if matched == nil || !time.Now().Before(matched.until) {
			return
		}
	}
	p := e.peerFor(ID(v.Sender), false)
	if p == nil {
		return
	}
	if p.partialInvite != matched || !bytes.Equal(p.introNonce, v.Nonce) {
		p.partialInvite = matched
		p.introNonce = v.Nonce
		p.intro = [introParts][]byte{}
	}
	p.intro[v.Part-firstSealed] = v.Chunk
	for _, chunk := range p.intro {
		if chunk == nil {
			return
		}
	}
	key := e.local.open(v.Nonce, p.id, e.ID(), bytes.Join(p.intro[:], nil))
	p.intro = [introParts][]byte{}
	p.partialInvite = nil
	if key == nil {
		return
	}
	if !p.pinned && p.current == nil {
		p.invite = matched
	}
	if p.pinned && p.ek != nil && !bytes.Equal(p.ek.Bytes(), key.ek.Bytes()) {
		return
	}
	p.key, p.ek = key.verify, key.ek
	e.enrolled(p, r)
}
