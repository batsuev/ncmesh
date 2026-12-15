package ncmesh

import (
	"bytes"
	"crypto/hmac"
	"crypto/mlkem"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	w "github.com/norma-core/ncmesh/src/shared/meshgo/internal/wire"
)

const suite = "mesh/r1/ML-KEM-768/ML-DSA-65/SHA-384/proto"

var flightSize = [...]int{0, 4749, 4537, 3425, 112}

type handshake struct {
	nonce, transcript, secret, sid, root []byte
	dk                                   *mlkem.DecapsulationKey768
	outgoing                             w.Flight
	body, previous                       []byte
	started, sent                        time.Time
	path                                 route
}

func association(a, b ID) []byte { return hash(tuple([]byte("mesh-association-r1"), a[:], b[:])) }
func commitment(flight w.Flight, body []byte) []byte {
	return hash(tuple([]byte("mesh-flight-r1"), []byte{byte(flight)}, body))
}

func initiate(local credentials, remote ID, seq uint64) (*handshake, error) {
	if !initiator(local.id, remote) || seq == 0 || seq == ^uint64(0) {
		return nil, errInvalid
	}
	dk, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, err
	}
	nonce := random(32)
	header := (&w.Initiation{Suite: []byte(suite), Association: association(local.id, remote),
		Initiator: local.id[:], Responder: remote[:], Sequence: seq, Nonce: nonce,
		EncapsulationKey: dk.EncapsulationKey().Bytes()}).Marshal()
	sig, err := local.sign("initiation", hash(header))
	if err != nil {
		return nil, err
	}
	m := (&w.M1{Domain: []byte("mesh/sig"), Initiation: header, Signature: sig}).Marshal()
	return &handshake{nonce: nonce, dk: dk, started: time.Now(), outgoing: w.Flight_FLIGHT_M1, body: m, transcript: tuple(header, sig)}, nil
}

func readM1(local ID, nonce, body []byte) (*w.M1, *w.Initiation, bool) {
	m, ok := decode(body, w.NewM1Reader())
	if !ok || string(m.Domain) != "mesh/sig" || len(m.Initiation) != 1424 || len(m.Signature) != 3309 {
		return nil, nil, false
	}
	h, ok := decode(m.Initiation, w.NewInitiationReader())
	if !ok || string(h.Suite) != suite || len(h.Initiator) != 48 || !bytes.Equal(h.Responder, local[:]) ||
		!bytes.Equal(h.Nonce, nonce) || len(h.Nonce) != 32 || len(h.EncapsulationKey) != 1184 || h.Sequence == 0 || h.Sequence == ^uint64(0) {
		return nil, nil, false
	}
	remote := ID(h.Initiator)
	return m, h, initiator(remote, local) && bytes.Equal(h.Association, association(remote, local))
}

func respond(local credentials, pk *mldsa65.PublicKey, m *w.M1, h *w.Initiation) (*handshake, error) {
	if !verify(pk, "initiation", hash(m.Initiation), m.Signature) {
		return nil, errInvalid
	}
	ek, err := mlkem.NewEncapsulationKey768(h.EncapsulationKey)
	if err != nil {
		return nil, errInvalid
	}
	secret, ct := ek.Encapsulate()
	nb := random(32)
	t0 := tuple(tuple(m.Initiation, m.Signature), nb, ct)
	sid := hash(t0)
	sig, err := local.sign("responder", sid)
	if err != nil {
		return nil, err
	}
	fin := mac(derive(secret, "finished-B", sid), hash(tuple(t0, sig)))
	body := (&w.M2{Domain: []byte("mesh/responder"), InitiatorNonce: h.Nonce, ResponderNonce: nb,
		Ciphertext: ct, Signature: sig, Finished: fin}).Marshal()
	return &handshake{nonce: h.Nonce, started: time.Now(), outgoing: w.Flight_FLIGHT_M2, body: body, sid: sid, secret: secret, transcript: tuple(t0, sig, fin)}, nil
}

func (h *handshake) acceptM2(local credentials, pk *mldsa65.PublicKey, body []byte) error {
	m, ok := decode(body, w.NewM2Reader())
	if !ok || string(m.Domain) != "mesh/responder" || !bytes.Equal(m.InitiatorNonce, h.nonce) ||
		len(m.ResponderNonce) != 32 || len(m.Ciphertext) != 1088 || len(m.Finished) != 48 {
		return errInvalid
	}
	t0 := tuple(h.transcript, m.ResponderNonce, m.Ciphertext)
	sid := hash(t0)
	if !verify(pk, "responder", sid, m.Signature) {
		return errInvalid
	}
	ss, err := h.dk.Decapsulate(m.Ciphertext)
	if err != nil {
		return errInvalid
	}
	if !hmac.Equal(mac(derive(ss, "finished-B", sid), hash(tuple(t0, m.Signature))), m.Finished) {
		return errInvalid
	}
	t1 := tuple(t0, m.Signature, m.Finished)
	sig, err := local.sign("initiator", hash(t1))
	if err != nil {
		return err
	}
	fin := mac(derive(ss, "finished-A", sid), hash(tuple(t1, sig)))
	h.root = derive(ss, "session-root", hash(tuple(t1, sig, fin)))
	h.sid = sid
	h.dk = nil
	h.transcript = nil
	h.outgoing = w.Flight_FLIGHT_M3
	h.body = (&w.M3{Domain: []byte("mesh/finish"), Session: sid, Signature: sig, Finished: fin}).Marshal()
	return nil
}

func (h *handshake) confirm() []byte {
	return mac(derive(h.root, "confirm-B", h.sid), tuple([]byte("accepted"), h.sid))
}

func (h *handshake) acceptM3(pk *mldsa65.PublicKey, body []byte) error {
	m, ok := decode(body, w.NewM3Reader())
	if !ok || string(m.Domain) != "mesh/finish" || !bytes.Equal(m.Session, h.sid) ||
		!verify(pk, "initiator", hash(h.transcript), m.Signature) {
		return errInvalid
	}
	fin := mac(derive(h.secret, "finished-A", h.sid), hash(tuple(h.transcript, m.Signature)))
	if !hmac.Equal(fin, m.Finished) {
		return errInvalid
	}
	h.root = derive(h.secret, "session-root", hash(tuple(h.transcript, m.Signature, fin)))
	clear(h.secret)
	h.transcript = nil
	h.outgoing = w.Flight_FLIGHT_M4
	h.body = (&w.M4{Domain: []byte("mesh/ack/1"), Session: h.sid, Acknowledgement: h.confirm()}).Marshal()
	return nil
}

func (h *handshake) acceptM4(body []byte) bool {
	m, ok := decode(body, w.NewM4Reader())
	return ok && string(m.Domain) == "mesh/ack/1" && bytes.Equal(m.Session, h.sid) && hmac.Equal(m.Acknowledgement, h.confirm())
}
