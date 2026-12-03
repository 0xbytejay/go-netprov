// Read-only NetworkManager inspection, without BLE or profile changes.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"log"
	"os"
	"time"

	"github.com/0xbytejay/go-netprov/networkmanager"
)

func main() {
	iface := flag.String("interface", "wlan0", "NetworkManager Wi-Fi interface")
	scan := flag.Bool("scan", false, "request a fresh Wi-Fi scan")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	backend, err := networkmanager.Open(ctx, networkmanager.Options{Interface: *iface})
	if err != nil {
		log.Fatal(err)
	}
	defer backend.Close()
	status, err := backend.Status(ctx)
	if err != nil {
		log.Fatal(err)
	}
	result := map[string]any{"interface": *iface, "status": status}
	if *scan {
		points, err := backend.Scan(ctx)
		if err != nil {
			log.Fatal(err)
		}
		result["access_points"] = points
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(result); err != nil {
		log.Fatal(err)
	}
}
