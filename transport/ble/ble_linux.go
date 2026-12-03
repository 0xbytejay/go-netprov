//go:build linux

package ble

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/0xbytejay/go-netprov/internal/bluetooth"
)

func fromGATT(r bluetooth.GATTRequest) request {
	return request{device: r.Device, offset: r.Offset, mtu: r.MTU, prepare: r.PrepareAuthorize, link: r.Link, writeType: r.WriteType}
}

func toGATT(err error) error {
	if err == nil {
		return nil
	}
	var e *operationError
	if errors.As(err, &e) {
		return &bluetooth.GATTError{Name: e.code, Message: e.message}
	}
	return &bluetooth.GATTError{Name: "Failed", Message: "request failed"}
}

func (s *Server) service() (*bluetooth.Service, error) {
	uuid, err := bluetooth.ParseUUID(s.cfg.ServiceUUID)
	if err != nil {
		return nil, err
	}
	service := &bluetooth.Service{UUID: uuid}
	for _, ep := range s.cfg.Endpoints {
		name := ep.Name
		text, _ := CharacteristicUUID(s.cfg.ServiceUUID, ep.UUID)
		characteristicUUID, err := bluetooth.ParseUUID(text)
		if err != nil {
			return nil, err
		}
		value := &bluetooth.Characteristic{}
		value.SetRequestHandlers(func(r bluetooth.GATTRequest) ([]byte, error) {
			response, err := s.read(fromGATT(r), name)
			return response, toGATT(err)
		}, func(r bluetooth.GATTRequest, data []byte) error {
			return toGATT(s.write(fromGATT(r), name, data))
		})
		service.Characteristics = append(service.Characteristics, bluetooth.CharacteristicConfig{
			Handle: value, UUID: characteristicUUID,
			Flags:       bluetooth.CharacteristicReadPermission | bluetooth.CharacteristicWritePermission,
			Descriptors: []bluetooth.DescriptorConfig{{UUID: bluetooth.New16BitUUID(0x2901), Value: []byte(name)}},
		})
	}
	return service, nil
}

// Run registers a connectable BLE advertisement and protocomm GATT service.
// The host must run BlueZ and a system D-Bus. Cancel ctx or call Close to stop.
// The process needs permission to power the controller and register services.
func (s *Server) Run(ctx context.Context) (runErr error) {
	if err := s.begin(ctx); err != nil {
		return err
	}
	defer func() { runErr = errors.Join(runErr, s.Close()) }()
	adapter := bluetooth.NewAdapter(s.cfg.AdapterID)
	if err := adapter.Enable(); err != nil {
		return fmt.Errorf("ble: initialize BlueZ adapter: %w", err)
	}
	// The local WatchConnections API supplies object paths and handles removal
	// without relying on the upstream peripheral callback's cached MAC data.
	adapter.SetConnectionStateHandler(nil)
	var service *bluetooth.Service
	var advertisement *bluetooth.Advertisement
	var registered, advertised bool
	var watchCancel context.CancelFunc
	var monitor <-chan error
	var cleanupOnce sync.Once
	var cleanupErr error
	cleanup := func() error {
		cleanupOnce.Do(func() {
			s.cancel()
			if watchCancel != nil {
				watchCancel()
			}
			if monitor != nil {
				<-monitor
			}
			if advertised {
				cleanupErr = errors.Join(cleanupErr, advertisement.Stop())
			}
			if registered {
				cleanupErr = errors.Join(cleanupErr, adapter.RemoveService(service))
			}
			cleanupErr = errors.Join(cleanupErr, adapter.Reset())
		})
		return cleanupErr
	}
	// Until published below, Run owns cleanup even if Close races setup.
	defer func() { runErr = errors.Join(runErr, cleanup()) }()
	if err := adapter.PowerOn(); err != nil {
		return fmt.Errorf("ble: power on controller: %w", err)
	}
	if err := adapter.CheckGATTSupport(); err != nil {
		return fmt.Errorf("ble: controller capability: %w", err)
	}
	watchCtx, cancel := context.WithCancel(s.ctx)
	watchCancel = cancel
	var err error
	monitor, err = adapter.WatchConnections(watchCtx, func(path string, connected bool) {
		if !connected {
			s.disconnected(path)
		}
	})
	if err != nil {
		return fmt.Errorf("ble: monitor connections: %w", err)
	}
	service, err = s.service()
	if err != nil {
		return err
	}
	if err := adapter.AddService(service); err != nil {
		return fmt.Errorf("ble: register GATT service: %w", err)
	}
	registered = true
	advertisement = adapter.DefaultAdvertisement()
	if err := advertisement.Configure(bluetooth.AdvertisementOptions{
		LocalName:         s.cfg.DeviceName,
		ServiceUUIDs:      []bluetooth.UUID{service.UUID},
		AdvertisementType: bluetooth.AdvertisingTypeInd,
	}); err != nil {
		return fmt.Errorf("ble: configure advertisement: %w", err)
	}
	if err := advertisement.Start(); err != nil {
		return fmt.Errorf("ble: start advertisement: %w", err)
	}
	advertised = true
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.stopHardware = cleanup
	s.mu.Unlock()
	select {
	case <-s.ctx.Done():
		return nil
	case err, ok := <-monitor:
		if !ok {
			return errors.New("ble: connection monitor stopped")
		}
		return err
	}
}
