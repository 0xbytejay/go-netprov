// Package security implements the device side of Espressif protocomm security
// schemes 0, 1, and 2. Handshake messages are serialized SessionData protobufs.
//
// A Session belongs to one transport connection. Its methods are concurrency
// safe, but the caller must serialize an entire decrypt/handle/encrypt exchange:
// both directions share one cipher stream or nonce sequence, as in ESP-IDF.
// Security 1 provides the original protocol's AES-CTR encryption, without a MAC.
// Security 2 implements sec_patch_ver=1, including authenticated encryption and
// a fresh nonce for every operation. The historical reused-nonce variant is not
// supported.
package security

import (
	"bytes"
	"crypto/cipher"
	"errors"
	"fmt"
	"sync"

	"github.com/0xbytejay/go-netprov/internal/pb"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

const (
	Version0 uint32 = 0
	Version1 uint32 = 1
	Version2 uint32 = 2

	// Security2PatchVersion must be advertised in the proto-ver endpoint when
	// Security 2 is selected, so clients increment their AES-GCM nonces.
	Security2PatchVersion uint32 = 1

	maxHandshakeSize = 128 * 1024
)

var (
	ErrUnsupportedVersion = errors.New("security: unsupported security version")
	ErrInvalidConfig      = errors.New("security: invalid configuration")
	ErrInvalidMessage     = errors.New("security: invalid handshake message")
	ErrInvalidState       = errors.New("security: unexpected handshake state")
	ErrAuthentication     = errors.New("security: authentication failed")
	ErrNotEstablished     = errors.New("security: session is not established")
	ErrClosed             = errors.New("security: session is closed")
	ErrNonceExhausted     = errors.New("security: nonce counter exhausted")
)

// Config selects one protocomm scheme. ProofOfPossession is used by Security 1;
// an empty PoP selects the protocol's unauthenticated key-exchange variant.
// Security 2 requires Username and either Password, or both Salt and Verifier.
// Salt may also be supplied with Password; otherwise a fresh salt is generated.
// Supplied byte slices are copied. Password is used only during New.
type Config struct {
	Version           uint32
	ProofOfPossession string
	Username          string
	Password          string
	Salt              []byte
	Verifier          []byte
}

type sessionState uint8

const (
	stateCommand0 sessionState = iota
	stateCommand1
	stateEstablished
	stateClosed
)

// Session is a connection-scoped device-side security context. A failed
// handshake or authenticated decryption permanently closes it; create a new
// Session to retry. Do not copy a Session after first use.
type Session struct {
	mu      sync.Mutex
	version uint32
	state   sessionState
	pop     []byte
	stream  cipher.Stream
	device  []byte
	client  []byte
	srp     *srpSession
	aead    cipher.AEAD
	nonce   [12]byte
}

// New constructs a fresh session without processing any peer data.
func New(cfg Config) (*Session, error) {
	s := &Session{version: cfg.Version}
	switch cfg.Version {
	case Version0:
	case Version1:
		s.pop = []byte(cfg.ProofOfPossession)
	case Version2:
		var err error
		s.srp, err = newSRPSession(cfg)
		if err != nil {
			return nil, err
		}
	default:
		return nil, ErrUnsupportedVersion
	}
	return s, nil
}

// Version returns the immutable security scheme number.
func (s *Session) Version() uint32 { return s.version }

// Established reports whether the handshake has completed successfully.
func (s *Session) Established() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.state == stateEstablished
}

// Close discards the session's cipher state and credentials. It is idempotent.
func (s *Session) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closeLocked()
}

func (s *Session) closeLocked() {
	s.state = stateClosed
	clear(s.pop)
	s.pop = nil
	clear(s.client)
	s.client = nil
	clear(s.device)
	s.device = nil
	s.stream = nil
	s.aead = nil
	clear(s.nonce[:])
	if s.srp != nil {
		s.srp.clear()
		s.srp = nil
	}
}

// Handshake consumes exactly one SessionData command and returns its response.
// Malformed packets, wrong versions, failed proofs and replayed/out-of-order
// commands close the session. Errors never contain credentials or key material.
func (s *Session) Handshake(packet []byte) (out []byte, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state == stateClosed {
		return nil, ErrClosed
	}
	defer func() {
		if err != nil {
			s.closeLocked()
		}
	}()
	if s.state == stateEstablished {
		return nil, ErrInvalidState
	}
	if len(packet) == 0 || len(packet) > maxHandshakeSize {
		return nil, ErrInvalidMessage
	}
	req := new(pb.SessionData)
	if e := (proto.UnmarshalOptions{RecursionLimit: 16}).Unmarshal(packet, req); e != nil || hasUnknown(req.ProtoReflect()) {
		return nil, ErrInvalidMessage
	}
	if req.SecVer != pb.SecSchemeVersion(s.version) {
		return nil, fmt.Errorf("%w: security scheme mismatch", ErrInvalidMessage)
	}
	var resp *pb.SessionData
	switch s.version {
	case Version0:
		in := req.GetSec0()
		if in == nil || in.Msg != pb.Sec0MsgType_S0_Session_Command || in.GetSc() == nil {
			return nil, ErrInvalidMessage
		}
		resp = &pb.SessionData{Proto: &pb.SessionData_Sec0{Sec0: &pb.Sec0Payload{
			Msg:     pb.Sec0MsgType_S0_Session_Response,
			Payload: &pb.Sec0Payload_Sr{Sr: &pb.S0SessionResp{Status: pb.Status_Success}},
		}}}
		s.state = stateEstablished
	case Version1:
		resp, err = s.handshake1(req)
	case Version2:
		resp, err = s.handshake2(req)
	}
	if err != nil {
		return nil, err
	}
	out, err = proto.Marshal(resp)
	return out, err
}

// hasUnknown rejects fields not in the selected official handshake schemas,
// including unknown fields nested inside a oneof command.
func hasUnknown(m protoreflect.Message) bool {
	if len(m.GetUnknown()) != 0 {
		return true
	}
	found := false
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if fd.Kind() == protoreflect.MessageKind && hasUnknown(v.Message()) {
			found = true
			return false
		}
		return true
	})
	return found
}

// Encrypt encrypts one device response. Security 0 returns a copy. In Security 1
// it advances the same CTR stream that Decrypt and the handshake use.
func (s *Session) Encrypt(plaintext []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cryptLocked(plaintext, true)
}

// Decrypt decrypts one client request. Security 2 authentication failures close
// the session. Security 1 has no integrity tag, so its payloads still require
// strict application-level parsing; it cannot authenticate arbitrary ciphertext.
func (s *Session) Decrypt(ciphertext []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cryptLocked(ciphertext, false)
}

func (s *Session) cryptLocked(data []byte, encrypt bool) ([]byte, error) {
	if s.state == stateClosed {
		return nil, ErrClosed
	}
	if s.state != stateEstablished {
		return nil, ErrNotEstablished
	}
	switch s.version {
	case Version0:
		return bytes.Clone(data), nil
	case Version1:
		out := make([]byte, len(data))
		s.stream.XORKeyStream(out, data)
		return out, nil
	case Version2:
		return s.crypt2(data, encrypt)
	default:
		return nil, ErrUnsupportedVersion
	}
}
