// Real BLE transport with mock Wi-Fi: suitable for first phone interoperability tests.
package main

import (
	"github.com/0xbytejay/go-netprov/internal/exampleapp"
	"log"
)

func main() {
	if err := exampleapp.Run(exampleapp.Options{Name: "PROV_MOCK", Mock: true}); err != nil {
		log.Fatal(err)
	}
}
