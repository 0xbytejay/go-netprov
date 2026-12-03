// Package ble exposes Espressif protocomm endpoints over BLE GATT.
// Linux hardware support uses the TinyGo Bluetooth BlueZ implementation in
// internal/bluetooth. It communicates with BlueZ directly over D-Bus.
package ble

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const DefaultServiceUUID = "1775244d-6b43-439b-877c-060f2d9bed07"

// Endpoint maps the 16-bit portion of a 128-bit characteristic UUID to the
// endpoint name advertised by its Characteristic User Description (0x2901).
type Endpoint struct {
	Name string
	UUID uint16
}

func DefaultEndpoints() []Endpoint {
	return []Endpoint{{"prov-ctrl", 0xff4f}, {"prov-scan", 0xff50}, {"prov-session", 0xff51}, {"prov-config", 0xff52}, {"proto-ver", 0xff53}}
}

// Handler processes a whole protocomm request. sessionID is unique to one BLE
// peer connection and must not be interpreted as a stable device identifier.
// Implementations must honor cancellation and may receive concurrent calls
// from different peers. Calls within one session are serialized.
type Handler interface {
	Handle(ctx context.Context, sessionID, endpoint string, request []byte) ([]byte, error)
	CloseSession(sessionID string)
}

type Config struct {
	DeviceName  string
	ServiceUUID string
	Endpoints   []Endpoint
	Handler     Handler
	AdapterID   string
	// MaxMessageSize is at most the 512-byte GATT attribute limit.
	MaxMessageSize int
	RequestTimeout time.Duration
	MaxSessions    int
}

type Server struct {
	cfg          Config
	mu           sync.Mutex
	sessions     map[string]*session
	ctx          context.Context
	cancel       context.CancelFunc
	started      bool
	closed       bool
	stopHardware func() error
	nextID       atomic.Uint64
}

type session struct {
	id        string
	ctx       context.Context
	cancel    context.CancelFunc
	mu        sync.Mutex
	closed    atomic.Bool
	responses map[string][]byte
	reads     map[string][]byte
	closeOnce sync.Once
}

var adapterPattern = regexp.MustCompile(`^hci[0-9]+$`)
var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
var endpointPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

func New(cfg Config) (*Server, error) {
	if cfg.Handler == nil {
		return nil, errors.New("ble: handler is required")
	}
	if cfg.DeviceName == "" {
		cfg.DeviceName = "GoNetProv"
	}
	if strings.IndexByte(cfg.DeviceName, 0) >= 0 || len(cfg.DeviceName) > 29 {
		return nil, errors.New("ble: device name must be 1 to 29 bytes without NUL")
	}
	if cfg.ServiceUUID == "" {
		cfg.ServiceUUID = DefaultServiceUUID
	}
	if !uuidPattern.MatchString(cfg.ServiceUUID) {
		return nil, errors.New("ble: service UUID must be a 128-bit UUID")
	}
	cfg.ServiceUUID = strings.ToLower(cfg.ServiceUUID)
	if cfg.AdapterID == "" {
		cfg.AdapterID = "hci0"
	}
	if !adapterPattern.MatchString(cfg.AdapterID) {
		return nil, errors.New("ble: invalid adapter ID")
	}
	if cfg.MaxMessageSize == 0 {
		cfg.MaxMessageSize = 512
	}
	if cfg.MaxMessageSize < 1 || cfg.MaxMessageSize > 512 {
		return nil, errors.New("ble: message size must be between 1 and 512")
	}
	if cfg.RequestTimeout == 0 {
		cfg.RequestTimeout = 15 * time.Second
	}
	if cfg.RequestTimeout < 0 {
		return nil, errors.New("ble: request timeout must be positive")
	}
	if cfg.MaxSessions == 0 {
		cfg.MaxSessions = 8
	}
	if cfg.MaxSessions < 1 {
		return nil, errors.New("ble: max sessions must be positive")
	}
	if len(cfg.Endpoints) == 0 {
		cfg.Endpoints = DefaultEndpoints()
	} else {
		cfg.Endpoints = append([]Endpoint(nil), cfg.Endpoints...)
	}
	if len(cfg.Endpoints) > 32 {
		return nil, errors.New("ble: too many endpoints")
	}
	names, ids := map[string]bool{}, map[uint16]bool{}
	for _, ep := range cfg.Endpoints {
		if !endpointPattern.MatchString(ep.Name) || ep.UUID == 0 {
			return nil, errors.New("ble: invalid endpoint")
		}
		if names[ep.Name] || ids[ep.UUID] {
			return nil, errors.New("ble: duplicate endpoint name or UUID")
		}
		names[ep.Name], ids[ep.UUID] = true, true
	}
	return &Server{cfg: cfg, sessions: make(map[string]*session)}, nil
}

// CharacteristicUUID uses the same replacement as protocomm_ble.c: bytes
// 12..13 of the little-endian service UUID (bits 16..31 in its textual form).
func CharacteristicUUID(serviceUUID string, id uint16) (string, error) {
	if !uuidPattern.MatchString(serviceUUID) {
		return "", errors.New("ble: invalid service UUID")
	}
	return fmt.Sprintf("%s%04x%s", strings.ToLower(serviceUUID[:4]), id, strings.ToLower(serviceUUID[8:])), nil
}

func (s *Server) endpointExists(name string) bool {
	for _, ep := range s.cfg.Endpoints {
		if ep.Name == name {
			return true
		}
	}
	return false
}

// request is kept independent of BlueZ so session isolation can be tested
// without opening a system bus or touching a Bluetooth adapter.
type request struct {
	device    string
	offset    uint16
	mtu       uint16
	prepare   bool
	link      string
	writeType string
}

type operationError struct{ code, message string }

func (e *operationError) Error() string  { return e.code + ": " + e.message }
func opError(code, message string) error { return &operationError{code, message} }

func (s *Server) validate(r request, endpoint string) error {
	prefix := "/org/bluez/" + s.cfg.AdapterID + "/dev_"
	if !strings.HasPrefix(r.device, prefix) || len(r.device) != len(prefix)+17 {
		return opError("NotAuthorized", "missing peer identity")
	}
	for i, c := range r.device[len(prefix):] {
		if i%3 == 2 {
			if c != '_' {
				return opError("NotAuthorized", "invalid peer identity")
			}
			continue
		}
		if !((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f')) {
			return opError("NotAuthorized", "invalid peer identity")
		}
	}
	if r.link != "" && r.link != "LE" {
		return opError("NotSupported", "LE transport required")
	}
	if r.mtu != 0 && (r.mtu < 23 || r.mtu > 517) {
		return opError("Failed", "invalid ATT MTU")
	}
	if !s.endpointExists(endpoint) {
		return opError("NotSupported", "unknown endpoint")
	}
	return nil
}

func (s *Server) peer(r request, create bool) (*session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.ctx == nil || s.ctx.Err() != nil {
		return nil, opError("NotPermitted", "transport is stopped")
	}
	p := s.sessions[r.device]
	if p == nil && create {
		if len(s.sessions) >= s.cfg.MaxSessions {
			return nil, opError("InProgress", "session limit reached")
		}
		ctx, cancel := context.WithCancel(s.ctx)
		p = &session{id: fmt.Sprintf("ble:%d:%s", s.nextID.Add(1), r.device), ctx: ctx, cancel: cancel, responses: make(map[string][]byte), reads: make(map[string][]byte)}
		s.sessions[r.device] = p
	}
	return p, nil
}

func (s *Server) write(r request, endpoint string, data []byte) error {
	if err := s.validate(r, endpoint); err != nil {
		return err
	}
	if r.writeType != "" && r.writeType != "request" && r.writeType != "reliable" {
		return opError("NotSupported", "write with response required")
	}
	if len(data) == 0 || int(r.offset)+len(data) > s.cfg.MaxMessageSize {
		return opError("InvalidValueLength", "request exceeds GATT attribute limit")
	}
	if r.prepare {
		// BlueZ owns the Prepare/Execute Write queue and cancellation. This
		// authorizes a fragment without advancing the security session.
		_, err := s.peer(r, false)
		return err
	}
	if r.offset != 0 {
		return opError("InvalidOffset", "whole requests must start at offset zero")
	}
	p, err := s.peer(r, true)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed.Load() || p.ctx.Err() != nil {
		return opError("NotConnected", "session closed")
	}
	// A failed new request must never leave a previous successful response.
	clear(p.responses[endpoint])
	delete(p.responses, endpoint)
	ctx, cancel := context.WithTimeout(p.ctx, s.cfg.RequestTimeout)
	defer cancel()
	response, err := s.cfg.Handler.Handle(ctx, p.id, endpoint, append([]byte(nil), data...))
	if err != nil || ctx.Err() != nil {
		p.cancel()
		p.closed.Store(true)
		clearResponses(p.responses)
		clearResponses(p.reads)
		p.closeOnce.Do(func() { s.cfg.Handler.CloseSession(p.id) })
		// Do not expose handler error strings, which may contain credentials.
		return opError("Failed", "request failed")
	}
	if p.closed.Load() {
		return opError("NotConnected", "session closed")
	}
	if len(response) > s.cfg.MaxMessageSize {
		p.cancel()
		p.closed.Store(true)
		clearResponses(p.responses)
		clearResponses(p.reads)
		p.closeOnce.Do(func() { s.cfg.Handler.CloseSession(p.id) })
		return opError("InvalidValueLength", "response exceeds GATT attribute limit")
	}
	p.responses[endpoint] = append([]byte{}, response...)
	return nil
}

func (s *Server) read(r request, endpoint string) ([]byte, error) {
	if err := s.validate(r, endpoint); err != nil {
		return nil, err
	}
	p, err := s.peer(r, false)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, opError("NotPermitted", "no response for this peer")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed.Load() {
		return nil, opError("NotConnected", "session closed")
	}
	value, exists := p.responses[endpoint]
	if !exists {
		return nil, opError("NotPermitted", "no response for this endpoint")
	}
	if r.offset == 0 {
		clear(p.reads[endpoint])
		p.reads[endpoint] = append([]byte{}, value...)
	} else if snapshot, ok := p.reads[endpoint]; ok {
		// Preserve one long-read snapshot even if the same client starts a
		// later write before its old Read Blob transaction finishes.
		value = snapshot
	} else {
		return nil, opError("InvalidOffset", "read must start at offset zero")
	}
	if int(r.offset) > len(value) {
		return nil, opError("InvalidOffset", "offset exceeds response")
	}
	// Read Blob offsets are absolute, so retries are idempotent. At EOF an
	// empty value terminates a response whose length is exactly MTU-1.
	mtu := int(r.mtu)
	if mtu == 0 {
		mtu = 23
	}
	end := int(r.offset) + mtu - 1
	if end > len(value) {
		end = len(value)
	}
	return append([]byte{}, value[int(r.offset):end]...), nil
}

func clearResponses(m map[string][]byte) {
	for key, value := range m {
		clear(value)
		delete(m, key)
	}
}

func (s *Server) disconnected(device string) {
	s.mu.Lock()
	p := s.sessions[device]
	delete(s.sessions, device)
	if p != nil {
		p.closed.Store(true)
		p.cancel()
	}
	s.mu.Unlock()
	if p != nil {
		p.mu.Lock()
		clearResponses(p.responses)
		clearResponses(p.reads)
		p.closeOnce.Do(func() { s.cfg.Handler.CloseSession(p.id) })
		p.mu.Unlock()
	}
}

// Close cancels requests, unregisters GATT/advertising, and forgets all peers.
// A Server is single-use; create a new Server to advertise again after Close.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	if s.cancel != nil {
		s.cancel()
	}
	stop := s.stopHardware
	s.stopHardware = nil
	peers := make([]string, 0, len(s.sessions))
	for device := range s.sessions {
		peers = append(peers, device)
	}
	s.mu.Unlock()
	var err error
	if stop != nil {
		err = stop()
	}
	for _, device := range peers {
		s.disconnected(device)
	}
	return err
}

func (s *Server) begin(ctx context.Context) error {
	if ctx == nil {
		return errors.New("ble: context is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("ble: server is closed")
	}
	if s.started {
		return errors.New("ble: server is already running")
	}
	s.started = true
	s.ctx, s.cancel = context.WithCancel(ctx)
	return nil
}
