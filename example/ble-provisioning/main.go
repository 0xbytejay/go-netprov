// BLE provisioning using the real NetworkManager D-Bus backend.
package main

import (
	"github.com/0xbytejay/go-netprov/internal/exampleapp"
	"log"
)

func main() {
	if err := exampleapp.Run(exampleapp.Options{Name: "PROV_GONETPROV"}); err != nil {
		log.Fatal(err)
	}
}
