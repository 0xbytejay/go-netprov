package security

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"
)

type officialClient struct {
	t       *testing.T
	encoder *json.Encoder
	decoder *json.Decoder
}

func startOfficialClient(t *testing.T, version uint32, pop, username, password string) *officialClient {
	t.Helper()
	clientRoot := os.Getenv("GONETPROV_ESP_PROV_ROOT")
	idfRoot := os.Getenv("IDF_PATH")
	if clientRoot == "" || idfRoot == "" {
		t.Skip("set GONETPROV_ESP_PROV_ROOT and IDF_PATH to run the official Python client interop tests")
	}
	python := os.Getenv("GONETPROV_PYTHON")
	if python == "" {
		python = "python3"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	cmd := exec.CommandContext(ctx, python, "testdata/esp_client.py", "--client-root", clientRoot,
		"--idf-root", idfRoot, "--version", strconv.FormatUint(uint64(version), 10),
		"--pop", pop, "--username", username, "--password", password)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stdin.Close()
		err := cmd.Wait()
		cancel()
		if err != nil {
			t.Errorf("official client process: %v; stderr: %s", err, stderr.String())
		}
	})
	return &officialClient{t: t, encoder: json.NewEncoder(stdin), decoder: json.NewDecoder(stdout)}
}

func (c *officialClient) call(operation string, data []byte) []byte {
	c.t.Helper()
	if err := c.encoder.Encode(map[string]string{"op": operation, "data": hex.EncodeToString(data)}); err != nil {
		c.t.Fatal(err)
	}
	var response struct{ Data, Error string }
	if err := c.decoder.Decode(&response); err != nil {
		if err == io.EOF {
			c.t.Fatal("official client exited before responding; check its Python dependencies")
		}
		c.t.Fatal(err)
	}
	if response.Error != "" {
		c.t.Fatalf("official client operation %s failed: %s", operation, response.Error)
	}
	return decodeHex(c.t, response.Data)
}

func TestOfficialPythonClients(t *testing.T) {
	configs := map[string]Config{
		"security1-no-pop":   {Version: Version1},
		"security1-pop":      {Version: Version1, ProofOfPossession: "fixture-pop-only"},
		"security2-password": {Version: Version2, Username: "fixture-user", Password: "fixture-password"},
	}
	salt, verifier, err := GenerateVerifier("fixture-user", "fixture-password")
	if err != nil {
		t.Fatal(err)
	}
	configs["security2-verifier"] = Config{Version: Version2, Username: "fixture-user", Salt: salt, Verifier: verifier}
	for name, cfg := range configs {
		t.Run(name, func(t *testing.T) {
			client := startOfficialClient(t, cfg.Version, cfg.ProofOfPossession, "fixture-user", "fixture-password")
			s := newSession(t, cfg)
			cmd0 := client.call("start", nil)
			resp0, err := s.Handshake(cmd0)
			if err != nil {
				t.Fatal(err)
			}
			cmd1 := client.call("advance", resp0)
			resp1, err := s.Handshake(cmd1)
			if err != nil {
				t.Fatal(err)
			}
			client.call("advance", resp1)
			if !s.Established() {
				t.Fatal("official client handshake did not establish")
			}
			var oldCiphertext []byte
			for _, length := range []int{0, 1, 15, 16, 17, 513} {
				request := bytes.Repeat([]byte{0xa5}, length)
				wire := client.call("encrypt", request)
				oldCiphertext = bytes.Clone(wire)
				plain, err := s.Decrypt(wire)
				if err != nil || !bytes.Equal(request, plain) {
					t.Fatalf("official request length %d: %v", length, err)
				}
				response := bytes.Repeat([]byte{0x3c}, length+3)
				wire, err = s.Encrypt(response)
				if err != nil || !bytes.Equal(client.call("decrypt", wire), response) {
					t.Fatalf("official response length %d: %v", length, err)
				}
			}
			// A transcript from one session must not establish a fresh session,
			// even when replaying its original client public key first.
			fresh := newSession(t, cfg)
			if _, err := fresh.Handshake(cmd0); err != nil {
				t.Fatal(err)
			}
			if _, err := fresh.Handshake(cmd1); !errors.Is(err, ErrAuthentication) {
				t.Fatalf("proof replay across sessions: %v", err)
			}
			assertClosed(t, fresh)
			if cfg.Version == Version2 {
				if _, err := s.Decrypt(oldCiphertext); !errors.Is(err, ErrAuthentication) {
					t.Fatalf("official ciphertext replay accepted: %v", err)
				}
				assertClosed(t, s)
			}
		})
	}
}

func TestOfficialClientsWrongCredentials(t *testing.T) {
	for _, version := range []uint32{Version1, Version2} {
		t.Run(strconv.FormatUint(uint64(version), 10), func(t *testing.T) {
			cfg := Config{Version: version, ProofOfPossession: "fixture-correct-pop", Username: "fixture-user", Password: "fixture-password"}
			client := startOfficialClient(t, version, "fixture-wrong-pop", "fixture-user", "fixture-wrong-password")
			s := newSession(t, cfg)
			resp0, err := s.Handshake(client.call("start", nil))
			if err != nil {
				t.Fatal(err)
			}
			cmd1 := client.call("advance", resp0)
			if _, err := s.Handshake(cmd1); !errors.Is(err, ErrAuthentication) {
				t.Fatalf("wrong credential accepted: %v", err)
			}
			assertClosed(t, s)
		})
	}
}
