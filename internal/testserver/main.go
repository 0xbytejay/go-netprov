// testserver is a line-oriented protocomm peer for independent client tests.
// It uses mock Wi-Fi and never listens on a network socket.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	netprov "github.com/0xbytejay/go-netprov"
	"github.com/0xbytejay/go-netprov/security"
	"github.com/0xbytejay/go-netprov/wifi/mock"
)

func main() {
	version := flag.Uint("security", 1, "scheme")
	flag.Parse()
	manager, err := netprov.New(netprov.Config{Backend: mock.New(), Security: security.Config{
		Version: uint32(*version), ProofOfPossession: "test-pop", Username: "test-user", Password: "test-password"}, AllowInsecure: true})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer manager.Close()
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 4096), 128*1024)
	encoder := json.NewEncoder(os.Stdout)
	for scanner.Scan() {
		var request struct {
			Session  string `json:"session"`
			Endpoint string `json:"endpoint"`
			Data     []byte `json:"data"`
		}
		if err := json.Unmarshal(scanner.Bytes(), &request); err != nil {
			_ = encoder.Encode(map[string]any{"error": "invalid request"})
			continue
		}
		if request.Session == "" {
			request.Session = "interop"
		}
		data, err := manager.Handle(context.Background(), request.Session, request.Endpoint, request.Data)
		response := map[string]any{"data": data}
		if err != nil {
			response["error"] = err.Error()
		}
		if err := encoder.Encode(response); err != nil {
			os.Exit(1)
		}
	}
	if scanner.Err() != nil {
		os.Exit(1)
	}
}
