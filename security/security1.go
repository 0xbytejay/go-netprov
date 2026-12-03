package security

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"io"

	"github.com/0xbytejay/go-netprov/internal/pb"
)

// The transcript and single bidirectional CTR stream follow ESP-IDF
// components/protocomm/src/security/security1.c and esp_prov/security/security1.py.
func (s *Session) handshake1(req *pb.SessionData) (*pb.SessionData, error) {
	in := req.GetSec1()
	if in == nil {
		return nil, ErrInvalidMessage
	}
	switch s.state {
	case stateCommand0:
		if in.Msg != pb.Sec1MsgType_Session_Command0 || in.GetSc0() == nil || len(in.GetSc0().ClientPubkey) != 32 {
			return nil, ErrInvalidMessage
		}
		client, err := ecdh.X25519().NewPublicKey(in.GetSc0().ClientPubkey)
		if err != nil {
			return nil, ErrInvalidMessage
		}
		private, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, fmt.Errorf("security: generate X25519 key: %w", err)
		}
		shared, err := private.ECDH(client)
		if err != nil {
			return nil, ErrAuthentication // includes all-zero/low-order public keys
		}
		defer clear(shared)
		if len(s.pop) != 0 {
			digest := sha256.Sum256(s.pop)
			for i := range shared {
				shared[i] ^= digest[i]
			}
			clear(digest[:])
		}
		clear(s.pop)
		s.pop = nil
		iv := make([]byte, aes.BlockSize)
		if _, err := io.ReadFull(rand.Reader, iv); err != nil {
			return nil, fmt.Errorf("security: generate CTR IV: %w", err)
		}
		block, err := aes.NewCipher(shared)
		if err != nil {
			return nil, err
		}
		s.stream = cipher.NewCTR(block, iv)
		s.device = private.PublicKey().Bytes()
		s.client = bytes.Clone(client.Bytes())
		s.state = stateCommand1
		return &pb.SessionData{SecVer: pb.SecSchemeVersion_SecScheme1, Proto: &pb.SessionData_Sec1{Sec1: &pb.Sec1Payload{
			Msg: pb.Sec1MsgType_Session_Response0,
			Payload: &pb.Sec1Payload_Sr0{Sr0: &pb.SessionResp0{
				Status: pb.Status_Success, DevicePubkey: bytes.Clone(s.device), DeviceRandom: iv,
			}},
		}}}, nil
	case stateCommand1:
		if in.Msg != pb.Sec1MsgType_Session_Command1 || in.GetSc1() == nil || len(in.GetSc1().ClientVerifyData) != 32 {
			return nil, ErrInvalidMessage
		}
		proof := make([]byte, 32)
		s.stream.XORKeyStream(proof, in.GetSc1().ClientVerifyData)
		valid := subtle.ConstantTimeCompare(proof, s.device)
		clear(proof)
		if valid != 1 {
			return nil, ErrAuthentication
		}
		deviceProof := make([]byte, 32)
		s.stream.XORKeyStream(deviceProof, s.client)
		clear(s.device)
		s.device = nil
		clear(s.client)
		s.client = nil
		s.state = stateEstablished
		return &pb.SessionData{SecVer: pb.SecSchemeVersion_SecScheme1, Proto: &pb.SessionData_Sec1{Sec1: &pb.Sec1Payload{
			Msg:     pb.Sec1MsgType_Session_Response1,
			Payload: &pb.Sec1Payload_Sr1{Sr1: &pb.SessionResp1{Status: pb.Status_Success, DeviceVerifyData: deviceProof}},
		}}}, nil
	default:
		return nil, ErrInvalidState
	}
}
