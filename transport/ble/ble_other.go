//go:build !linux

package ble

import (
	"context"
	"errors"
)

// Run is available on Linux. Portable protocol/session tests remain usable on
// other hosts without linking platform Bluetooth drivers or requiring cgo.
func (s *Server) Run(ctx context.Context) error {
	return errors.New("ble: the protocomm GATT server requires Linux and BlueZ")
}
