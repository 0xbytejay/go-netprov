// Package exampleapp shares command-line setup between the runnable examples.
package exampleapp

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	netprov "github.com/0xbytejay/go-netprov"
	"github.com/0xbytejay/go-netprov/networkmanager"
	"github.com/0xbytejay/go-netprov/security"
	"github.com/0xbytejay/go-netprov/transport/ble"
	"github.com/0xbytejay/go-netprov/wifi"
	"github.com/0xbytejay/go-netprov/wifi/mock"
)

type Options struct {
	Name            string
	Mock            bool
	CustomEndpoints []netprov.Endpoint
}

func Run(options Options) error {
	name := flag.String("name", options.Name, "BLE advertised device name (at most 29 UTF-8 bytes)")
	iface := flag.String("interface", "wlan0", "NetworkManager Wi-Fi interface")
	adapter := flag.String("adapter", "hci0", "BlueZ adapter")
	version := flag.Uint("security", 1, "protocomm security scheme: 0, 1, or 2")
	pop := flag.String("pop", os.Getenv("NETPROV_POP"), "Security 1 PoP (prefer NETPROV_POP environment variable)")
	username := flag.String("username", os.Getenv("NETPROV_USERNAME"), "Security 2 username")
	password := flag.String("password", os.Getenv("NETPROV_PASSWORD"), "Security 2 password (prefer NETPROV_PASSWORD environment variable)")
	insecure := flag.Bool("allow-insecure", false, "explicitly allow unencrypted Security 0")
	noPop := flag.Bool("allow-no-pop", false, "explicitly allow Security 1 without device authentication")
	stopAfter := flag.Bool("stop-after-provisioned", false, "stop BLE five seconds after successful Wi-Fi activation")
	flag.Parse()
	if *version > 2 {
		return errors.New("security must be 0, 1, or 2")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	var backend wifi.Backend
	if options.Mock {
		backend = mock.New()
	} else {
		connection, err := networkmanager.Open(ctx, networkmanager.Options{Interface: *iface})
		if err != nil {
			return err
		}
		defer connection.Close()
		backend = connection
	}
	manager, err := netprov.New(netprov.Config{Backend: backend,
		Security:      security.Config{Version: uint32(*version), ProofOfPossession: *pop, Username: *username, Password: *password},
		AllowInsecure: *insecure, AllowNoPoP: *noPop, CustomEndpoints: options.CustomEndpoints})
	if err != nil {
		return err
	}
	defer manager.Close()
	var endpoints []ble.Endpoint
	for _, endpoint := range manager.Endpoints() {
		endpoints = append(endpoints, ble.Endpoint{Name: endpoint.Name, UUID: endpoint.UUID})
	}
	server, err := ble.New(ble.Config{DeviceName: *name, AdapterID: *adapter, Endpoints: endpoints, Handler: manager, MaxSessions: 4, RequestTimeout: 45 * time.Second})
	if err != nil {
		return err
	}
	defer server.Close()
	go func() {
		for event := range manager.Events() {
			if event.Err != nil {
				log.Printf("%s: %v", event.Type, event.Err)
			} else {
				log.Print(event.Type)
			}
			if *stopAfter && event.Type == "wifi-connected" {
				timer := time.NewTimer(5 * time.Second)
				select {
				case <-ctx.Done():
					timer.Stop()
					return
				case <-timer.C:
					cancel()
					return
				}
			}
		}
	}()
	fmt.Printf("GoNetProv %s: name=%s security=%d adapter=%s mock=%t\n", netprov.Version, *name, *version, *adapter, options.Mock)
	if options.Mock {
		fmt.Println("Mock network: GoNetProv-Demo; example password: test-password. Real Wi-Fi is unchanged.")
	}
	if err := server.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}
