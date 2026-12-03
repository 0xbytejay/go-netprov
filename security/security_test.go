package security

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/0xbytejay/go-netprov/internal/pb"
	"google.golang.org/protobuf/proto"
)

func packet(t *testing.T, m *pb.SessionData) []byte {
	t.Helper()
	b, err := proto.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func unpack(t *testing.T, b []byte) *pb.SessionData {
	t.Helper()
	m := new(pb.SessionData)
	if err := proto.Unmarshal(b, m); err != nil {
		t.Fatal(err)
	}
	return m
}

func newSession(t *testing.T, cfg Config) *Session {
	t.Helper()
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return s
}

func command0(t *testing.T, public []byte) []byte {
	t.Helper()
	return packet(t, &pb.SessionData{SecVer: pb.SecSchemeVersion_SecScheme1,
		Proto: &pb.SessionData_Sec1{Sec1: &pb.Sec1Payload{Payload: &pb.Sec1Payload_Sc0{
			Sc0: &pb.SessionCmd0{ClientPubkey: public},
		}}}})
}

// This is a separate client implementation built from stdlib primitives. It
// intentionally does not call any server cryptography/transcript helpers.
func client1(t *testing.T, s *Session, pop string) (cipher.Stream, []byte, error) {
	t.Helper()
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	response, err := s.Handshake(command0(t, private.PublicKey().Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	sr0 := unpack(t, response).GetSec1().GetSr0()
	if len(sr0.DevicePubkey) != 32 || len(sr0.DeviceRandom) != aes.BlockSize {
		t.Fatal("invalid Security 1 response dimensions")
	}
	serverPublic, err := ecdh.X25519().NewPublicKey(sr0.DevicePubkey)
	if err != nil {
		t.Fatal(err)
	}
	key, err := private.ECDH(serverPublic)
	if err != nil {
		t.Fatal(err)
	}
	if pop != "" {
		digest := sha256.Sum256([]byte(pop))
		for i := range key {
			key[i] ^= digest[i]
		}
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	ctr := cipher.NewCTR(block, sr0.DeviceRandom)
	proof := make([]byte, 32)
	ctr.XORKeyStream(proof, sr0.DevicePubkey)
	request := packet(t, &pb.SessionData{SecVer: pb.SecSchemeVersion_SecScheme1,
		Proto: &pb.SessionData_Sec1{Sec1: &pb.Sec1Payload{Msg: pb.Sec1MsgType_Session_Command1,
			Payload: &pb.Sec1Payload_Sc1{Sc1: &pb.SessionCmd1{ClientVerifyData: proof}},
		}}})
	response, err = s.Handshake(request)
	if err != nil {
		return ctr, nil, err
	}
	deviceProof := unpack(t, response).GetSec1().GetSr1().DeviceVerifyData
	clientPublic := make([]byte, len(deviceProof))
	ctr.XORKeyStream(clientPublic, deviceProof)
	if !bytes.Equal(clientPublic, private.PublicKey().Bytes()) {
		t.Fatal("device did not prove knowledge of the shared PoP")
	}
	return ctr, request, nil
}

func TestSecurity0(t *testing.T) {
	s := newSession(t, Config{Version: Version0})
	request := packet(t, &pb.SessionData{Proto: &pb.SessionData_Sec0{Sec0: &pb.Sec0Payload{
		Payload: &pb.Sec0Payload_Sc{Sc: &pb.S0SessionCmd{}},
	}}})
	response, err := s.Handshake(request)
	if err != nil || !s.Established() || s.Version() != Version0 {
		t.Fatalf("Security 0 handshake: %v", err)
	}
	resp := unpack(t, response).GetSec0()
	if resp.Msg != pb.Sec0MsgType_S0_Session_Response || resp.GetSr() == nil {
		t.Fatal("wrong Security 0 response")
	}
	input := []byte("plaintext")
	output, err := s.Decrypt(input)
	if err != nil || !bytes.Equal(input, output) {
		t.Fatalf("plaintext copy: %v", err)
	}
	output[0] ^= 1
	if input[0] != 'p' {
		t.Fatal("Security 0 aliased caller memory")
	}
}

func TestSecurity1BidirectionalStream(t *testing.T) {
	for _, pop := range []string{"", "fixture-pop-only"} {
		t.Run(pop, func(t *testing.T) {
			s := newSession(t, Config{Version: Version1, ProofOfPossession: pop})
			client, proof, err := client1(t, s, pop)
			if err != nil || proof == nil || !s.Established() {
				t.Fatalf("Security 1 handshake did not establish: %v", err)
			}
			for _, length := range []int{0, 1, 15, 16, 17, 513} {
				request := bytes.Repeat([]byte{0xa5}, length)
				wire := make([]byte, len(request))
				client.XORKeyStream(wire, request)
				plain, err := s.Decrypt(wire)
				if err != nil || !bytes.Equal(plain, request) {
					t.Fatalf("decrypt length %d: %v", length, err)
				}
				response := bytes.Repeat([]byte{0x3c}, length+3)
				wire, err = s.Encrypt(response)
				if err != nil {
					t.Fatal(err)
				}
				plain = make([]byte, len(wire))
				client.XORKeyStream(plain, wire)
				if !bytes.Equal(plain, response) {
					t.Fatalf("shared CTR stream diverged at length %d", length)
				}
			}
			if _, err := s.Handshake(proof); !errors.Is(err, ErrInvalidState) || s.Established() {
				t.Fatalf("replayed proof not rejected: %v", err)
			}
			assertClosed(t, s)
		})
	}
}

func TestSecurity1WrongPoP(t *testing.T) {
	s := newSession(t, Config{Version: Version1, ProofOfPossession: "fixture-server-pop"})
	_, proof, err := client1(t, s, "fixture-wrong-pop")
	if !errors.Is(err, ErrAuthentication) || proof != nil || s.Established() {
		t.Fatalf("wrong PoP authentication result: %v", err)
	}
	assertClosed(t, s)
}

func assertClosed(t *testing.T, s *Session) {
	t.Helper()
	if s.Established() {
		t.Fatal("closed session still established")
	}
	if _, err := s.Encrypt(nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("closed Encrypt: %v", err)
	}
	if _, err := s.Decrypt(nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("closed Decrypt: %v", err)
	}
	if _, err := s.Handshake([]byte{1}); !errors.Is(err, ErrClosed) {
		t.Fatalf("closed Handshake: %v", err)
	}
}

func TestUnestablishedAndClose(t *testing.T) {
	for _, version := range []uint32{0, 1, 2} {
		s := newSession(t, Config{Version: version, Username: "fixture-user", Password: "fixture-password"})
		if _, err := s.Encrypt(nil); !errors.Is(err, ErrNotEstablished) {
			t.Fatalf("unestablished Encrypt: %v", err)
		}
		if _, err := s.Decrypt(nil); !errors.Is(err, ErrNotEstablished) {
			t.Fatalf("unestablished Decrypt: %v", err)
		}
		s.Close()
		s.Close()
		assertClosed(t, s)
	}
}

func TestInvalidHandshakeClosesSession(t *testing.T) {
	cases := map[string][]byte{
		"empty":              nil,
		"malformed protobuf": {0xff},
		"missing payload":    packet(t, &pb.SessionData{SecVer: pb.SecSchemeVersion_SecScheme1}),
		"wrong version":      packet(t, &pb.SessionData{SecVer: pb.SecSchemeVersion_SecScheme2}),
		"short key":          command0(t, make([]byte, 31)),
		"long key":           command0(t, make([]byte, 33)),
		"low-order key":      command0(t, make([]byte, 32)),
		"command1 first": packet(t, &pb.SessionData{SecVer: pb.SecSchemeVersion_SecScheme1,
			Proto: &pb.SessionData_Sec1{Sec1: &pb.Sec1Payload{Msg: pb.Sec1MsgType_Session_Command1,
				Payload: &pb.Sec1Payload_Sc1{Sc1: &pb.SessionCmd1{ClientVerifyData: make([]byte, 32)}},
			}}}),
		"unknown field": {0x10, 0x01, 0xf8, 0x07, 0x01},
	}
	for name, request := range cases {
		t.Run(name, func(t *testing.T) {
			s := newSession(t, Config{Version: Version1})
			if _, err := s.Handshake(request); err == nil {
				t.Fatal("invalid handshake accepted")
			}
			assertClosed(t, s)
		})
	}
}

func TestSecurity1Command0ReplayCloses(t *testing.T) {
	s := newSession(t, Config{Version: Version1})
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	request := command0(t, private.PublicKey().Bytes())
	if _, err := s.Handshake(request); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Handshake(request); err == nil {
		t.Fatal("command0 replay accepted")
	}
	assertClosed(t, s)
}

func decodeHex(t *testing.T, value string) []byte {
	t.Helper()
	b, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSRP3072OfficialClientVector(t *testing.T) {
	data, err := os.ReadFile("testdata/srp3072.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Username, Password, Salt, Verifier, A, B, SecretB, ClientProof, DeviceProof, AESKey string
	}
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	srp, err := newSRPSession(Config{Username: v.Username, Salt: decodeHex(t, v.Salt), Verifier: decodeHex(t, v.Verifier)})
	if err != nil {
		t.Fatal(err)
	}
	defer srp.clear()
	public, err := srp.begin(decodeHex(t, v.A), decodeHex(t, v.SecretB))
	if err != nil {
		t.Fatal(err)
	}
	for name, got := range map[string][]byte{"B": public, "ClientProof": srp.expected[:], "DeviceProof": srp.proof[:], "AESKey": srp.key[:]} {
		want := map[string]string{"B": v.B, "ClientProof": v.ClientProof, "DeviceProof": v.DeviceProof, "AESKey": v.AESKey}[name]
		if !bytes.Equal(got, decodeHex(t, want)) {
			t.Errorf("%s differs from official esp_prov SRP client", name)
		}
	}
	derived, err := GenerateVerifierWithSalt(v.Username, v.Password, decodeHex(t, v.Salt))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(derived, decodeHex(t, v.Verifier)) {
		t.Error("password-derived verifier differs from official client")
	}
}

func TestGenerateVerifierWithSaltValidation(t *testing.T) {
	for _, test := range []struct {
		username, password string
		salt               []byte
	}{
		{"", "fixture-password", make([]byte, 16)},
		{"fixture-user", "", make([]byte, 16)},
		{"fixture-user", "fixture-password", nil},
		{"fixture-user", "fixture-password", make([]byte, 65536)},
	} {
		if _, err := GenerateVerifierWithSalt(test.username, test.password, test.salt); !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("invalid verifier derivation parameters: %v", err)
		}
	}
}

func gcmSession(t *testing.T) (*Session, cipher.AEAD) {
	t.Helper()
	key := bytes.Repeat([]byte{0x42}, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	s := &Session{version: Version2, state: stateEstablished, aead: aead}
	copy(s.nonce[:8], []byte("testonly"))
	binary.BigEndian.PutUint32(s.nonce[8:], 1)
	t.Cleanup(s.Close)
	return s, aead
}

func TestSecurity2NonceSequenceAndReplay(t *testing.T) {
	s, client := gcmSession(t)
	nonce := s.nonce
	request := client.Seal(nil, nonce[:], []byte("request"), nil)
	plain, err := s.Decrypt(request)
	if err != nil || string(plain) != "request" {
		t.Fatalf("first decrypt: %v", err)
	}
	binary.BigEndian.PutUint32(nonce[8:], 2)
	response, err := s.Encrypt([]byte("response"))
	if err != nil {
		t.Fatal(err)
	}
	plain, err = client.Open(nil, nonce[:], response, nil)
	if err != nil || string(plain) != "response" || binary.BigEndian.Uint32(s.nonce[8:]) != 3 {
		t.Fatalf("response/shared nonce: %v", err)
	}
	if _, err := s.Decrypt(request); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("replayed ciphertext accepted: %v", err)
	}
	assertClosed(t, s)
}

func TestSecurity2AuthenticationFailureCloses(t *testing.T) {
	for _, data := range [][]byte{nil, make([]byte, 15), make([]byte, 16), make([]byte, 31)} {
		s, _ := gcmSession(t)
		if _, err := s.Decrypt(data); !errors.Is(err, ErrAuthentication) {
			t.Fatalf("invalid GCM ciphertext: %v", err)
		}
		assertClosed(t, s)
	}
}

func TestSecurity2MalformedAndDegenerateKeys(t *testing.T) {
	nMinus1 := bytes.Clone(srpPrime)
	nMinus1[len(nMinus1)-1]--
	for name, public := range map[string][]byte{
		"empty": nil, "zero": make([]byte, 384), "one": {1},
		"N-minus-one": nMinus1, "N": srpPrime, "oversized": make([]byte, 385),
	} {
		t.Run(name, func(t *testing.T) {
			s := newSession(t, Config{Version: Version2, Username: "fixture-user", Password: "fixture-password"})
			request := packet(t, &pb.SessionData{SecVer: pb.SecSchemeVersion_SecScheme2,
				Proto: &pb.SessionData_Sec2{Sec2: &pb.Sec2Payload{Payload: &pb.Sec2Payload_Sc0{
					Sc0: &pb.S2SessionCmd0{ClientUsername: []byte("fixture-user"), ClientPubkey: public},
				}}}})
			if _, err := s.Handshake(request); err == nil {
				t.Fatal("invalid SRP public key accepted")
			}
			assertClosed(t, s)
		})
	}
}

func TestSecurity2ProofValidation(t *testing.T) {
	for name, proof := range map[string][]byte{"missing": nil, "short": make([]byte, 63), "long": make([]byte, 65), "wrong": make([]byte, 64)} {
		t.Run(name, func(t *testing.T) {
			s := newSession(t, Config{Version: Version2, Username: "fixture-user", Password: "fixture-password"})
			request := packet(t, &pb.SessionData{SecVer: pb.SecSchemeVersion_SecScheme2,
				Proto: &pb.SessionData_Sec2{Sec2: &pb.Sec2Payload{Payload: &pb.Sec2Payload_Sc0{
					Sc0: &pb.S2SessionCmd0{ClientUsername: []byte("fixture-user"), ClientPubkey: []byte{5}},
				}}}})
			if _, err := s.Handshake(request); err != nil {
				t.Fatal(err)
			}
			request = packet(t, &pb.SessionData{SecVer: pb.SecSchemeVersion_SecScheme2,
				Proto: &pb.SessionData_Sec2{Sec2: &pb.Sec2Payload{Msg: pb.Sec2MsgType_S2Session_Command1,
					Payload: &pb.Sec2Payload_Sc1{Sc1: &pb.S2SessionCmd1{ClientProof: proof}},
				}}})
			if _, err := s.Handshake(request); err == nil {
				t.Fatal("invalid client proof authenticated")
			}
			assertClosed(t, s)
		})
	}
}

func TestSecurity2NonceNeverWraps(t *testing.T) {
	s, _ := gcmSession(t)
	binary.BigEndian.PutUint32(s.nonce[8:], ^uint32(0))
	if _, err := s.Encrypt(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Encrypt(nil); !errors.Is(err, ErrNonceExhausted) {
		t.Fatalf("nonce reused after overflow: %v", err)
	}
	assertClosed(t, s)
}

func TestInvalidConfig(t *testing.T) {
	for _, cfg := range []Config{
		{Version: 3},
		{Version: 2},
		{Version: 2, Username: "user"},
		{Version: 2, Username: "user", Password: "fixture", Verifier: []byte{5}},
		{Version: 2, Username: "user", Verifier: []byte{5}},
		{Version: 2, Username: "user", Password: "fixture", Salt: make([]byte, 65536)},
		{Version: 2, Username: "user", Salt: make([]byte, 16), Verifier: []byte{0}},
		{Version: 2, Username: "user", Salt: make([]byte, 16), Verifier: []byte{1}},
	} {
		if _, err := New(cfg); err == nil {
			t.Fatalf("invalid configuration accepted: version %d", cfg.Version)
		}
	}
}

func FuzzHandshake(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x10, 0x01, 0x5a, 0x00})
	f.Add([]byte{0xff})
	f.Fuzz(func(t *testing.T, packet []byte) {
		s, err := New(Config{Version: Version1, ProofOfPossession: "fuzz-fixture"})
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		_, _ = s.Handshake(packet)
	})
}
