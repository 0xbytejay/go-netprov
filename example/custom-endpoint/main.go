// A protected custom-data endpoint alongside standard BLE Wi-Fi provisioning.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"

	netprov "github.com/0xbytejay/go-netprov"
	"github.com/0xbytejay/go-netprov/internal/exampleapp"
)

func main() {
	endpoint := netprov.Endpoint{Name: "custom-data", UUID: 0xff54, Handler: func(ctx context.Context, id string, request []byte) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !json.Valid(request) {
			return nil, errors.New("custom-data expects JSON")
		}
		return json.Marshal(map[string]any{"status": "ok", "application": "go-netprov", "received_bytes": len(request)})
	}}
	if err := exampleapp.Run(exampleapp.Options{Name: "PROV_CUSTOM", CustomEndpoints: []netprov.Endpoint{endpoint}}); err != nil {
		log.Fatal(err)
	}
}
