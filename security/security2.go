package security

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"unicode/utf8"

	"filippo.io/bigmod"
	"github.com/0xbytejay/go-netprov/internal/pb"
)

// ESP-IDF's 3072-bit SRP group (RFC 5054), generator 5. All wire integers
// are unsigned big-endian. k and u hash integers padded to 384 bytes;
// S and B use minimal encodings, while proofs retain A's wire encoding.
const srpPrimeHex = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF"

var (
	srpPrime   = mustDecodePrime()
	srpModulus = mustSRPModulus()
)

func mustDecodePrime() []byte {
	n, err := hex.DecodeString(srpPrimeHex)
	if err != nil || len(n) != 384 {
		panic("security: invalid built-in SRP group")
	}
	return n
}

func mustSRPModulus() *bigmod.Modulus {
	n, err := bigmod.NewModulus(srpPrime)
	if err != nil {
		panic("security: invalid built-in SRP modulus")
	}
	return n
}

type srpSession struct {
	username string
	salt     []byte
	verifier *bigmod.Nat
	expected [sha512.Size]byte
	proof    [sha512.Size]byte
	key      [32]byte
}

func (s *srpSession) clear() {
	clear(s.salt)
	s.salt = nil
	clearNat(s.verifier)
	s.verifier = nil
	clear(s.expected[:])
	clear(s.proof[:])
	clear(s.key[:])
	s.username = ""
}

func clearNat(n *bigmod.Nat) {
	if n != nil {
		clear(n.Bits())
	}
}

func validUsername(username string) bool {
	return len(username) != 0 && len(username) <= 65535 && utf8.ValidString(username)
}

// GenerateVerifier creates the salt and verifier for Security 2 without storing
// a plaintext password in server configuration. The returned verifier is an
// unsigned big-endian SRP integer. Protect it as a credential.
func GenerateVerifier(username, password string) (salt, verifier []byte, err error) {
	if !validUsername(username) || len(password) == 0 {
		return nil, nil, ErrInvalidConfig
	}
	salt, err = randomSalt()
	if err != nil {
		return nil, nil, err
	}
	verifier, err = GenerateVerifierWithSalt(username, password, salt)
	if err != nil {
		return nil, nil, err
	}
	return salt, verifier, nil
}

// GenerateVerifierWithSalt derives a Security 2 verifier using an explicit salt.
// Salt must be nonempty and fit the protocol's uint16 length. This lets a
// long-lived manager discard Password before constructing connection sessions.
func GenerateVerifierWithSalt(username, password string, salt []byte) ([]byte, error) {
	if !validUsername(username) || len(password) == 0 || len(salt) == 0 || len(salt) > 65535 {
		return nil, ErrInvalidConfig
	}
	v := passwordVerifier(username, password, salt)
	defer clearNat(v)
	return minimal(v.Bytes(srpModulus)), nil
}

func randomSalt() ([]byte, error) {
	salt := make([]byte, 16)
	// esp_prov converts salts through an integer. Avoid a leading zero so a
	// generated salt retains the same byte encoding in that official client.
	for {
		if _, err := io.ReadFull(rand.Reader, salt); err != nil {
			return nil, fmt.Errorf("security: generate SRP salt: %w", err)
		}
		if salt[0] != 0 {
			return salt, nil
		}
	}
}

func newSRPSession(cfg Config) (*srpSession, error) {
	if !validUsername(cfg.Username) || (cfg.Password == "" && len(cfg.Verifier) == 0) ||
		(cfg.Password != "" && len(cfg.Verifier) != 0) {
		return nil, ErrInvalidConfig
	}
	salt := bytes.Clone(cfg.Salt)
	if len(salt) == 0 {
		if len(cfg.Verifier) != 0 {
			return nil, ErrInvalidConfig
		}
		var err error
		salt, err = randomSalt()
		if err != nil {
			return nil, err
		}
	}
	if len(salt) > 65535 {
		return nil, fmt.Errorf("%w: SRP salt exceeds the protocol's uint16 length", ErrInvalidConfig)
	}
	var verifier *bigmod.Nat
	if cfg.Password != "" {
		verifier = passwordVerifier(cfg.Username, cfg.Password, salt)
	} else {
		if len(cfg.Verifier) > srpModulus.Size() {
			return nil, ErrInvalidConfig
		}
		var err error
		verifier, err = bigmod.NewNat().SetBytes(cfg.Verifier, srpModulus)
		if err != nil {
			return nil, ErrInvalidConfig
		}
	}
	if verifier.IsZero() == 1 || verifier.IsOne() == 1 || verifier.IsMinusOne(srpModulus) == 1 {
		clearNat(verifier)
		return nil, ErrInvalidConfig
	}
	return &srpSession{username: cfg.Username, salt: salt, verifier: verifier}, nil
}

func passwordVerifier(username, password string, salt []byte) *bigmod.Nat {
	h := sha512.New()
	h.Write([]byte(username))
	h.Write([]byte{':'})
	p := []byte(password)
	h.Write(p)
	clear(p)
	inner := h.Sum(nil)
	defer clear(inner)
	x := hash512(salt, inner)
	defer clear(x[:])
	return bigmod.NewNat().Exp(bigmod.NewNat().SetUint(5).ExpandFor(srpModulus), x[:], srpModulus)
}

func hash512(parts ...[]byte) (out [sha512.Size]byte) {
	h := sha512.New()
	for _, part := range parts {
		h.Write(part)
	}
	h.Sum(out[:0])
	return out
}

func minimal(b []byte) []byte {
	for len(b) > 1 && b[0] == 0 {
		b = b[1:]
	}
	return b
}

// begin computes ESP-IDF's server transcript. b is a fixed-width secret
// exponent, generated with crypto/rand by handshake2. Private modular
// exponentiation, multiplication, and addition use constant-time bigmod APIs.
func (s *srpSession) begin(clientBytes, b []byte) (public []byte, err error) {
	if len(clientBytes) == 0 || len(clientBytes) > srpModulus.Size() {
		return nil, ErrInvalidMessage
	}
	A, err := bigmod.NewNat().SetBytes(clientBytes, srpModulus)
	if err != nil || A.IsZero() == 1 || A.IsOne() == 1 || A.IsMinusOne(srpModulus) == 1 {
		return nil, ErrAuthentication
	}
	// Integers shorter than 384 bytes are accepted because the official
	// Python client sends minimal encodings. Proofs retain A's wire encoding,
	// matching esp_srp_get_session_key/esp_srp_exchange_proofs.
	g := bigmod.NewNat().SetUint(5).ExpandFor(srpModulus)
	gp := g.Bytes(srpModulus)
	kDigest := hash512(srpPrime, gp)
	k, err := bigmod.NewNat().SetBytes(kDigest[:], srpModulus)
	if err != nil {
		return nil, err
	}
	gb := bigmod.NewNat().Exp(g, b, srpModulus)
	defer clearNat(gb)
	kv, _ := bigmod.NewNat().SetBytes(k.Bytes(srpModulus), srpModulus)
	kv.Mul(s.verifier, srpModulus)
	defer clearNat(kv)
	B := kv.Add(gb, srpModulus)
	if B.IsZero() == 1 {
		return nil, ErrAuthentication
	}
	public = bytes.Clone(minimal(B.Bytes(srpModulus)))
	u := hash512(A.Bytes(srpModulus), B.Bytes(srpModulus))
	if subtle.ConstantTimeCompare(u[:], make([]byte, sha512.Size)) == 1 {
		return nil, ErrAuthentication
	}
	vu := bigmod.NewNat().Exp(s.verifier, u[:], srpModulus)
	defer clearNat(vu)
	avu := A.Mul(vu, srpModulus)
	defer clearNat(avu)
	S := bigmod.NewNat().Exp(avu, b, srpModulus)
	defer clearNat(S)
	secret := S.Bytes(srpModulus)
	defer clear(secret)
	K := hash512(minimal(secret))
	defer clear(K[:])
	hN := hash512(srpPrime)
	hG := hash512(gp)
	for i := range hN {
		hN[i] ^= hG[i]
	}
	hI := hash512([]byte(s.username))
	s.expected = hash512(hN[:], hI[:], s.salt, clientBytes, public, K[:])
	s.proof = hash512(clientBytes, s.expected[:], K[:])
	copy(s.key[:], K[:32])
	clearNat(s.verifier)
	s.verifier = nil
	return public, nil
}

func (s *Session) handshake2(req *pb.SessionData) (*pb.SessionData, error) {
	in := req.GetSec2()
	if in == nil {
		return nil, ErrInvalidMessage
	}
	switch s.state {
	case stateCommand0:
		if in.Msg != pb.Sec2MsgType_S2Session_Command0 || in.GetSc0() == nil {
			return nil, ErrInvalidMessage
		}
		cmd := in.GetSc0()
		if len(cmd.ClientUsername) == 0 || len(cmd.ClientUsername) > 65535 ||
			len(cmd.ClientPubkey) == 0 || len(cmd.ClientPubkey) > 384 {
			return nil, ErrInvalidMessage
		}
		if subtle.ConstantTimeCompare(cmd.ClientUsername, []byte(s.srp.username)) != 1 {
			return nil, ErrAuthentication
		}
		var b [32]byte
		if _, err := io.ReadFull(rand.Reader, b[:]); err != nil {
			return nil, fmt.Errorf("security: generate SRP secret: %w", err)
		}
		defer clear(b[:])
		b[0] |= 0x80 // a nonzero 256-bit secret
		public, err := s.srp.begin(cmd.ClientPubkey, b[:])
		if err != nil {
			return nil, err
		}
		s.state = stateCommand1
		return &pb.SessionData{SecVer: pb.SecSchemeVersion_SecScheme2, Proto: &pb.SessionData_Sec2{Sec2: &pb.Sec2Payload{
			Msg: pb.Sec2MsgType_S2Session_Response0,
			Payload: &pb.Sec2Payload_Sr0{Sr0: &pb.S2SessionResp0{
				Status: pb.Status_Success, DevicePubkey: public, DeviceSalt: bytes.Clone(s.srp.salt),
			}},
		}}}, nil
	case stateCommand1:
		if in.Msg != pb.Sec2MsgType_S2Session_Command1 || in.GetSc1() == nil || len(in.GetSc1().ClientProof) != sha512.Size {
			return nil, ErrInvalidMessage
		}
		if subtle.ConstantTimeCompare(in.GetSc1().ClientProof, s.srp.expected[:]) != 1 {
			return nil, ErrAuthentication
		}
		if _, err := io.ReadFull(rand.Reader, s.nonce[:8]); err != nil {
			return nil, fmt.Errorf("security: generate GCM nonce: %w", err)
		}
		binary.BigEndian.PutUint32(s.nonce[8:], 1)
		block, err := aes.NewCipher(s.srp.key[:])
		if err != nil {
			return nil, err
		}
		s.aead, err = cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		deviceProof := bytes.Clone(s.srp.proof[:])
		s.srp.clear()
		s.srp = nil
		s.state = stateEstablished
		return &pb.SessionData{SecVer: pb.SecSchemeVersion_SecScheme2, Proto: &pb.SessionData_Sec2{Sec2: &pb.Sec2Payload{
			Msg: pb.Sec2MsgType_S2Session_Response1,
			Payload: &pb.Sec2Payload_Sr1{Sr1: &pb.S2SessionResp1{
				Status: pb.Status_Success, DeviceProof: deviceProof, DeviceNonce: bytes.Clone(s.nonce[:]),
			}},
		}}}, nil
	default:
		return nil, ErrInvalidState
	}
}

func (s *Session) crypt2(data []byte, encrypt bool) ([]byte, error) {
	counter := binary.BigEndian.Uint32(s.nonce[8:])
	if counter == 0 {
		s.closeLocked()
		return nil, ErrNonceExhausted
	}
	var out []byte
	if encrypt {
		out = s.aead.Seal(nil, s.nonce[:], data, nil)
	} else {
		var err error
		out, err = s.aead.Open(nil, s.nonce[:], data, nil)
		if err != nil {
			s.closeLocked()
			return nil, ErrAuthentication
		}
	}
	// A wrapped zero is a terminal sentinel, never a nonce used for GCM.
	binary.BigEndian.PutUint32(s.nonce[8:], counter+1)
	return out, nil
}
