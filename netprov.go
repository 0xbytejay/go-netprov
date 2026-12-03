// Package netprov implements the device side of Espressif Unified Provisioning.
// Transports carry named request/response endpoints; Wi-Fi operations are
// delegated to a backend. This package does not operate Bluetooth or spawn tools.
package netprov

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"github.com/0xbytejay/go-netprov/security"
	"github.com/0xbytejay/go-netprov/wifi"
)

const Version = "0.1.0-dev"

var (
	ErrClosed          = errors.New("provisioning manager is closed")
	ErrSession         = errors.New("an established provisioning session is required")
	ErrTooManySessions = errors.New("too many provisioning sessions")
	ErrEndpoint        = errors.New("unknown provisioning endpoint")
)

// HandlerFunc handles a custom endpoint after the session has been authenticated.
type HandlerFunc func(context.Context, string, []byte) ([]byte, error)

type Endpoint struct {
	Name    string
	UUID    uint16
	Handler HandlerFunc
}

type Config struct {
	Backend  wifi.Backend
	Security security.Config
	// AllowInsecure explicitly opts into unencrypted Security 0.
	AllowInsecure bool
	// AllowNoPoP explicitly opts into Security 1 without device authentication.
	AllowNoPoP       bool
	SessionTimeout   time.Duration
	OperationTimeout time.Duration
	MaxSessions      int
	MaxMessageSize   int
	CustomEndpoints  []Endpoint
	AppInfo          map[string]any
}

type Event struct {
	Type  string
	State wifi.State
	// Err contains backend/protocol errors, never the credentials themselves.
	Err error
}

type session struct {
	mu                sync.Mutex
	crypto            *security.Session
	pending           *wifi.Config
	pendingGeneration uint64
	ctx               context.Context
	cancel            context.CancelFunc
	closed            atomic.Bool
	// last and inFlight are protected by Manager.mu.
	last     time.Time
	inFlight int
}

type Manager struct {
	cfg              Config
	ctx              context.Context
	cancel           context.CancelFunc
	mu               sync.Mutex
	closed           bool
	sessions         map[string]*session
	endpoints        []Endpoint
	custom           map[string]HandlerFunc
	version          []byte
	events           chan Event
	scanning         bool
	scan             *scanOperation
	scanErr          error
	accessPoints     []wifi.AccessPoint
	connecting       bool
	connectErr       error
	connectCancel    context.CancelFunc
	connectDone      chan struct{}
	connectAttempt   uint64
	configGeneration uint64
	resetting        bool
}

func New(cfg Config) (*Manager, error) {
	if cfg.Backend == nil {
		return nil, errors.New("a Wi-Fi backend is required")
	}
	if cfg.Security.Version == 0 && !cfg.AllowInsecure {
		return nil, errors.New("Security 0 requires AllowInsecure")
	}
	if cfg.Security.Version == 1 && cfg.Security.ProofOfPossession == "" && !cfg.AllowNoPoP {
		return nil, errors.New("Security 1 requires proof of possession or explicit AllowNoPoP")
	}
	cfg.Security.Salt = bytes.Clone(cfg.Security.Salt)
	cfg.Security.Verifier = bytes.Clone(cfg.Security.Verifier)
	if cfg.Security.Version == security.Version2 && cfg.Security.Password != "" && len(cfg.Security.Verifier) == 0 {
		var err error
		if len(cfg.Security.Salt) == 0 {
			cfg.Security.Salt, cfg.Security.Verifier, err = security.GenerateVerifier(cfg.Security.Username, cfg.Security.Password)
		} else {
			cfg.Security.Verifier, err = security.GenerateVerifierWithSalt(cfg.Security.Username, cfg.Security.Password, cfg.Security.Salt)
		}
		if err != nil {
			return nil, err
		}
		cfg.Security.Password = ""
	}
	probe, err := security.New(cfg.Security)
	if err != nil {
		return nil, err
	}
	probe.Close()
	if cfg.SessionTimeout <= 0 {
		cfg.SessionTimeout = 10 * time.Minute
	}
	if cfg.OperationTimeout <= 0 {
		cfg.OperationTimeout = 45 * time.Second
	}
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = 4
	}
	if cfg.MaxMessageSize <= 0 {
		cfg.MaxMessageSize = 512
	}
	if cfg.MaxMessageSize < 128 || cfg.MaxMessageSize > 65536 {
		return nil, errors.New("invalid maximum message size")
	}
	ctx, cancel := context.WithCancel(context.Background())
	m := &Manager{cfg: cfg, ctx: ctx, cancel: cancel, sessions: make(map[string]*session),
		custom: make(map[string]HandlerFunc), events: make(chan Event, 32),
		endpoints: []Endpoint{{Name: "prov-ctrl", UUID: 0xff4f}, {Name: "prov-scan", UUID: 0xff50},
			{Name: "prov-session", UUID: 0xff51}, {Name: "prov-config", UUID: 0xff52}, {Name: "proto-ver", UUID: 0xff53}}}
	names, uuids := map[string]bool{}, map[uint16]bool{}
	for _, endpoint := range m.endpoints {
		names[endpoint.Name] = true
		uuids[endpoint.UUID] = true
	}
	validName := regexp.MustCompile(`^[a-zA-Z0-9_-]{1,32}$`)
	for _, endpoint := range cfg.CustomEndpoints {
		if !validName.MatchString(endpoint.Name) || names[endpoint.Name] || uuids[endpoint.UUID] || endpoint.UUID < 0xff54 || endpoint.Handler == nil {
			cancel()
			return nil, errors.New("invalid or duplicate custom endpoint")
		}
		names[endpoint.Name] = true
		uuids[endpoint.UUID] = true
		m.endpoints = append(m.endpoints, endpoint)
		m.custom[endpoint.Name] = endpoint.Handler
	}
	capabilities := []string{"wifi_prov", "wifi_scan"}
	if cfg.Security.Version == 0 {
		capabilities = append(capabilities, "no_sec")
	}
	if cfg.Security.Version == 1 && cfg.Security.ProofOfPossession == "" {
		capabilities = append(capabilities, "no_pop")
	}
	info := make(map[string]any, len(cfg.AppInfo)+2)
	for key, value := range cfg.AppInfo {
		if key == "prov" {
			cancel()
			return nil, errors.New("app info cannot replace the reserved prov field")
		}
		info[key] = value
	}
	patch := 0
	if cfg.Security.Version == 2 {
		patch = 1
	}
	info["prov"] = map[string]any{"ver": "v1.1", "sec_ver": cfg.Security.Version, "sec_patch_ver": patch, "cap": capabilities}
	info["gonetprov"] = map[string]any{"ver": Version, "cap": []string{"linux", "ble"}}
	m.version, err = json.Marshal(info)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("encode application metadata: %w", err)
	}
	if len(m.version) > cfg.MaxMessageSize {
		cancel()
		return nil, errors.New("application metadata exceeds maximum message size")
	}
	go m.expireSessions()
	return m, nil
}

func (m *Manager) Endpoints() []Endpoint { return append([]Endpoint(nil), m.endpoints...) }
func (m *Manager) VersionInfo() []byte   { return append([]byte(nil), m.version...) }
func (m *Manager) Events() <-chan Event  { return m.events }

func (m *Manager) emit(event Event) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.emitLocked(event)
}

func (m *Manager) emitLocked(event Event) {
	if m.closed {
		return
	}
	select {
	case m.events <- event:
	default:
	}
}

func closeSession(s *session) {
	s.closed.Store(true)
	s.cancel()
	// A callback can close its own session. The request cleans up when
	// it releases the lock if it is still using the session.
	if s.mu.TryLock() {
		s.pending = nil
		s.crypto.Close()
		s.mu.Unlock()
	}
}

func (m *Manager) CloseSession(id string) {
	m.mu.Lock()
	s := m.sessions[id]
	delete(m.sessions, id)
	m.mu.Unlock()
	if s != nil {
		closeSession(s)
	}
}

func (m *Manager) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	m.cancel()
	clear(m.cfg.Security.Salt)
	clear(m.cfg.Security.Verifier)
	m.cfg.Security.Salt = nil
	m.cfg.Security.Verifier = nil
	m.cfg.Security.Password = ""
	m.cfg.Security.ProofOfPossession = ""
	all := m.sessions
	m.sessions = make(map[string]*session)
	close(m.events)
	m.mu.Unlock()
	for _, s := range all {
		closeSession(s)
	}
	return nil
}

func (m *Manager) getSession(id string, create bool) (*session, error) {
	if id == "" {
		return nil, errors.New("session identifier is empty")
	}
	now := time.Now()
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, ErrClosed
	}
	expired := m.pruneSessionsLocked(now)
	s := m.sessions[id]
	var err error
	if s == nil && create {
		if len(m.sessions) >= m.cfg.MaxSessions {
			err = ErrTooManySessions
		} else {
			var crypto *security.Session
			crypto, err = security.New(m.cfg.Security)
			if err == nil {
				ctx, cancel := context.WithCancel(m.ctx)
				s = &session{crypto: crypto, ctx: ctx, cancel: cancel, last: now}
				m.sessions[id] = s
			}
		}
	}
	if s != nil {
		s.inFlight++
	}
	m.mu.Unlock()
	for _, old := range expired {
		closeSession(old)
	}
	if err != nil {
		return nil, err
	}
	if s == nil {
		return nil, ErrSession
	}
	return s, nil
}

func (m *Manager) pruneSessionsLocked(now time.Time) []*session {
	var expired []*session
	for key, s := range m.sessions {
		if s.inFlight == 0 && now.Sub(s.last) >= m.cfg.SessionTimeout {
			delete(m.sessions, key)
			expired = append(expired, s)
		}
	}
	return expired
}

func (m *Manager) expireSessions() {
	ticker := time.NewTicker(min(m.cfg.SessionTimeout, time.Minute))
	defer ticker.Stop()
	for {
		select {
		case <-m.ctx.Done():
			return
		case now := <-ticker.C:
			m.mu.Lock()
			expired := m.pruneSessionsLocked(now)
			m.mu.Unlock()
			for _, s := range expired {
				closeSession(s)
			}
		}
	}
}

func (m *Manager) invalidateSession(id string, s *session) {
	m.mu.Lock()
	if m.sessions[id] == s {
		delete(m.sessions, id)
	}
	m.mu.Unlock()
	closeSession(s)
}

func (m *Manager) finishRequest(s *session) {
	s.mu.Unlock()
	if s.closed.Load() {
		closeSession(s)
	}
	m.mu.Lock()
	s.inFlight--
	s.last = time.Now()
	m.mu.Unlock()
}

// Handle processes one complete protocomm message. A transport must serialize
// requests on a connection, preserve response bytes for long reads, and call
// CloseSession when that BLE connection ends.
func (m *Manager) Handle(ctx context.Context, id, endpoint string, request []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(request) > m.cfg.MaxMessageSize {
		if endpoint != "proto-ver" {
			m.CloseSession(id)
		}
		return nil, errors.New("provisioning request is too large")
	}
	m.mu.Lock()
	closed := m.closed
	m.mu.Unlock()
	if closed {
		return nil, ErrClosed
	}
	if endpoint == "proto-ver" {
		return m.VersionInfo(), nil
	}
	if endpoint != "prov-session" && endpoint != "prov-config" && endpoint != "prov-scan" && endpoint != "prov-ctrl" && m.custom[endpoint] == nil {
		m.CloseSession(id)
		return nil, ErrEndpoint
	}
	s, err := m.getSession(id, endpoint == "prov-session")
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer m.finishRequest(s)
	if s.closed.Load() {
		return nil, ErrSession
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if endpoint == "prov-session" {
		response, err := s.crypto.Handshake(request)
		if err == nil {
			err = ctx.Err()
		}
		if err == nil {
			err = s.ctx.Err()
		}
		if err == nil && s.closed.Load() {
			err = ErrSession
		}
		if err == nil && len(response) > m.cfg.MaxMessageSize {
			err = errors.New("provisioning handshake response is too large")
		}
		if err != nil {
			m.invalidateSession(id, s)
			return nil, err
		}
		if s.crypto.Established() {
			m.emit(Event{Type: "session-established"})
		}
		return response, nil
	}
	if !s.crypto.Established() {
		return nil, ErrSession
	}
	plain, err := s.crypto.Decrypt(request)
	if err != nil {
		m.invalidateSession(id, s)
		return nil, err
	}
	var response []byte
	switch endpoint {
	case "prov-config":
		response, err = m.handleConfig(ctx, s, plain)
	case "prov-scan":
		response, err = m.handleScan(ctx, plain)
	case "prov-ctrl":
		response, err = m.handleControl(ctx, plain)
	default:
		response, err = m.custom[endpoint](ctx, id, plain)
	}
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		err = s.ctx.Err()
	}
	if err == nil && s.closed.Load() {
		err = ErrSession
	}
	if err != nil {
		// Security 1 consumes one shared CTR stream for each request/response.
		// A failed request cannot leave that stream available for reuse.
		m.invalidateSession(id, s)
		return nil, err
	}
	response, err = s.crypto.Encrypt(response)
	if err == nil && s.closed.Load() {
		err = ErrSession
	}
	if err != nil || len(response) > m.cfg.MaxMessageSize {
		m.invalidateSession(id, s)
		if err != nil {
			return nil, err
		}
		return nil, errors.New("provisioning response is too large")
	}
	return response, nil
}
