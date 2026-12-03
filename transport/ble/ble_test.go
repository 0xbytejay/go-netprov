package ble

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeHandler struct {
	mu     sync.Mutex
	calls  int
	closed []string
	fn     func(context.Context, string, string, []byte) ([]byte, error)
}

func (h *fakeHandler) Handle(ctx context.Context, id, ep string, data []byte) ([]byte, error) {
	h.mu.Lock()
	h.calls++
	fn := h.fn
	h.mu.Unlock()
	if fn != nil {
		return fn(ctx, id, ep, data)
	}
	return append([]byte(nil), data...), nil
}
func (h *fakeHandler) CloseSession(id string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed = append(h.closed, id)
}

func testServer(t *testing.T, h Handler) *Server {
	t.Helper()
	s, err := New(Config{Handler: h})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.begin(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func peer(mac string) request {
	return request{device: "/org/bluez/hci0/dev_" + mac, mtu: 23, link: "LE", writeType: "request"}
}

var peerA = peer("AA_BB_CC_DD_EE_01")
var peerB = peer("AA_BB_CC_DD_EE_02")

func assertCode(t *testing.T, err error, code string) {
	t.Helper()
	var e *operationError
	if !errors.As(err, &e) || e.code != code {
		t.Fatalf("error = %v, want %s", err, code)
	}
}

func TestEspressifEndpointUUIDs(t *testing.T) {
	for _, ep := range DefaultEndpoints() {
		got, err := CharacteristicUUID(DefaultServiceUUID, ep.UUID)
		if err != nil {
			t.Fatal(err)
		}
		want := map[string]string{"prov-ctrl": "1775ff4f", "prov-scan": "1775ff50", "prov-session": "1775ff51", "prov-config": "1775ff52", "proto-ver": "1775ff53"}[ep.Name] + "-6b43-439b-877c-060f2d9bed07"
		if got != want {
			t.Errorf("%s UUID = %s, want %s", ep.Name, got, want)
		}
	}
}

func TestResponsesArePrivateToPeerAndEndpoint(t *testing.T) {
	h := &fakeHandler{}
	s := testServer(t, h)
	if err := s.write(peerA, "prov-session", []byte("peer-a-secret")); err != nil {
		t.Fatal(err)
	}
	_, err := s.read(peerB, "prov-session")
	assertCode(t, err, "NotPermitted")
	_, err = s.read(peerA, "prov-config")
	assertCode(t, err, "NotPermitted")
	if err := s.write(peerB, "prov-session", []byte("peer-b-secret")); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		r    request
		want string
	}{{peerA, "peer-a-secret"}, {peerB, "peer-b-secret"}} {
		got, err := s.read(tt.r, "prov-session")
		if err != nil || string(got) != tt.want {
			t.Fatalf("read = %q,%v", got, err)
		}
		got[0] = 'X'
		again, _ := s.read(tt.r, "prov-session")
		if string(again) != tt.want {
			t.Fatal("response aliases returned buffer")
		}
	}
}

func TestLongReadOffsetsAndExactMTUEOF(t *testing.T) {
	response := bytes.Repeat([]byte("x"), 44)
	h := &fakeHandler{fn: func(context.Context, string, string, []byte) ([]byte, error) { return response, nil }}
	s := testServer(t, h)
	if err := s.write(peerA, "prov-scan", []byte{1}); err != nil {
		t.Fatal(err)
	}
	for _, offset := range []uint16{0, 22, 22, 44} {
		r := peerA
		r.offset = offset
		got, err := s.read(r, "prov-scan")
		if err != nil {
			t.Fatal(err)
		}
		want := 22
		if offset == 44 {
			want = 0
		}
		if len(got) != want {
			t.Fatalf("offset %d: length %d, want %d", offset, len(got), want)
		}
	}
	r := peerA
	r.offset = 45
	_, err := s.read(r, "prov-scan")
	assertCode(t, err, "InvalidOffset")
	r.offset = 0
	r.mtu = 517
	got, err := s.read(r, "prov-scan")
	if err != nil || !bytes.Equal(got, response) {
		t.Fatalf("large MTU read %d,%v", len(got), err)
	}
}

func TestPrepareAuthorizationDoesNotExecuteAndBlueZFinalWriteDoes(t *testing.T) {
	h := &fakeHandler{}
	s := testServer(t, h)
	r := peerA
	r.prepare = true
	if err := s.write(r, "prov-config", bytes.Repeat([]byte{1}, 18)); err != nil {
		t.Fatal(err)
	}
	r.offset = 18
	if err := s.write(r, "prov-config", bytes.Repeat([]byte{2}, 18)); err != nil {
		t.Fatal(err)
	}
	if h.calls != 0 || len(s.sessions) != 0 {
		t.Fatal("prepare authorization executed or allocated a session")
	}
	// BlueZ coalesces contiguous Prepare Writes and supplies the complete
	// value at Execute Write. This may exceed a single ATT packet's payload.
	full := bytes.Repeat([]byte{3}, 200)
	if err := s.write(peerA, "prov-config", full); err != nil {
		t.Fatal(err)
	}
	if h.calls != 1 {
		t.Fatalf("handler called %d times", h.calls)
	}
	r = peerA
	r.offset = 1
	assertCode(t, s.write(r, "prov-config", []byte{1}), "InvalidOffset")
	assertCode(t, s.write(peerA, "prov-config", bytes.Repeat([]byte{1}, 513)), "InvalidValueLength")
}

func TestLongReadSnapshotSurvivesLaterWrite(t *testing.T) {
	h := &fakeHandler{}
	s := testServer(t, h)
	old := bytes.Repeat([]byte("a"), 44)
	newValue := bytes.Repeat([]byte("b"), 44)
	if err := s.write(peerA, "prov-scan", old); err != nil {
		t.Fatal(err)
	}
	if _, err := s.read(peerA, "prov-scan"); err != nil {
		t.Fatal(err)
	}
	if err := s.write(peerA, "prov-scan", newValue); err != nil {
		t.Fatal(err)
	}
	r := peerA
	r.offset = 22
	got, err := s.read(r, "prov-scan")
	if err != nil || !bytes.Equal(got, old[22:]) {
		t.Fatalf("old snapshot = %q,%v", got, err)
	}
	got, err = s.read(peerA, "prov-scan")
	if err != nil || !bytes.Equal(got, newValue[:22]) {
		t.Fatalf("new read = %q,%v", got, err)
	}
}

func TestDisconnectClearsSessionAndReconnectUsesNewID(t *testing.T) {
	var ids []string
	h := &fakeHandler{fn: func(_ context.Context, id, _ string, b []byte) ([]byte, error) { ids = append(ids, id); return b, nil }}
	s := testServer(t, h)
	if err := s.write(peerA, "prov-session", []byte{1}); err != nil {
		t.Fatal(err)
	}
	s.disconnected(peerA.device)
	_, err := s.read(peerA, "prov-session")
	assertCode(t, err, "NotPermitted")
	if err := s.write(peerA, "prov-session", []byte{2}); err != nil {
		t.Fatal(err)
	}
	if len(ids) != 2 || ids[0] == ids[1] {
		t.Fatalf("reused session ID: %v", ids)
	}
	if len(h.closed) != 1 || h.closed[0] != ids[0] {
		t.Fatalf("closed = %v", h.closed)
	}
}

func TestFailedRequestCannotReadOldResponseOrExposeSecrets(t *testing.T) {
	n := 0
	h := &fakeHandler{fn: func(context.Context, string, string, []byte) ([]byte, error) {
		n++
		if n > 1 {
			return nil, errors.New("private password contents")
		}
		return []byte("old response"), nil
	}}
	s := testServer(t, h)
	if err := s.write(peerA, "prov-config", []byte{1}); err != nil {
		t.Fatal(err)
	}
	err := s.write(peerA, "prov-config", []byte{2})
	assertCode(t, err, "Failed")
	if strings.Contains(err.Error(), "password") {
		t.Fatal("handler error leaked")
	}
	_, err = s.read(peerA, "prov-config")
	assertCode(t, err, "NotConnected")
	s.disconnected(peerA.device)
	if len(h.closed) != 1 {
		t.Fatalf("CloseSession called %d times", len(h.closed))
	}
}

func TestCloseCancelsInFlightHandlerAndErasesResponses(t *testing.T) {
	started := make(chan struct{})
	h := &fakeHandler{fn: func(ctx context.Context, _ string, _ string, _ []byte) ([]byte, error) {
		close(started)
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	s := testServer(t, h)
	written := make(chan error, 1)
	go func() { written <- s.write(peerA, "prov-config", []byte{1}) }()
	<-started
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-written:
		assertCode(t, err, "Failed")
	case <-time.After(time.Second):
		t.Fatal("handler did not stop")
	}
	if len(h.closed) != 1 || len(s.sessions) != 0 {
		t.Fatalf("cleanup incomplete: closed=%v, sessions=%d", h.closed, len(s.sessions))
	}
}

func TestRejectMissingOrOtherAdapterIdentityAndWriteCommands(t *testing.T) {
	s := testServer(t, &fakeHandler{})
	for _, device := range []string{"", "/org/bluez/hci1/dev_AA_BB_CC_DD_EE_01", "/org/bluez/hci0/dev_AA_BB_CC_DD_EE_01/extra", "/org/bluez/hci0/dev_ZZ_BB_CC_DD_EE_01"} {
		r := peerA
		r.device = device
		assertCode(t, s.write(r, "prov-config", []byte{1}), "NotAuthorized")
	}
	r := peerA
	r.writeType = "command"
	assertCode(t, s.write(r, "prov-config", []byte{1}), "NotSupported")
	r = peerA
	r.link = "BR/EDR"
	assertCode(t, s.write(r, "prov-config", []byte{1}), "NotSupported")
}

func TestConfigurationValidation(t *testing.T) {
	for _, cfg := range []Config{
		{}, {Handler: &fakeHandler{}, MaxMessageSize: 513}, {Handler: &fakeHandler{}, AdapterID: "hci0/../hci1"},
		{Handler: &fakeHandler{}, Endpoints: []Endpoint{{"same", 1}, {"same", 2}}},
		{Handler: &fakeHandler{}, Endpoints: []Endpoint{{"a", 1}, {"b", 1}}},
	} {
		if _, err := New(cfg); err == nil {
			t.Fatalf("accepted bad config: %+v", cfg)
		}
	}
}

func TestRequestDeadlineAndOversizedResponseCloseSecuritySession(t *testing.T) {
	for _, test := range []struct {
		name string
		fn   func(context.Context, string, string, []byte) ([]byte, error)
		code string
	}{
		{"deadline", func(ctx context.Context, _ string, _ string, _ []byte) ([]byte, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}, "Failed"},
		{"oversized", func(context.Context, string, string, []byte) ([]byte, error) { return make([]byte, 513), nil }, "InvalidValueLength"},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := &fakeHandler{fn: test.fn}
			s, err := New(Config{Handler: h, RequestTimeout: 5 * time.Millisecond})
			if err != nil {
				t.Fatal(err)
			}
			if err := s.begin(context.Background()); err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			assertCode(t, s.write(peerA, "prov-session", []byte{1}), test.code)
			if len(h.closed) != 1 {
				t.Fatalf("security session not closed: %v", h.closed)
			}
			_, err = s.read(peerA, "prov-session")
			assertCode(t, err, "NotConnected")
		})
	}
}

func TestSessionLimitIsReleasedOnDisconnect(t *testing.T) {
	s, err := New(Config{Handler: &fakeHandler{}, MaxSessions: 1})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.begin(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.write(peerA, "prov-session", []byte{1}); err != nil {
		t.Fatal(err)
	}
	assertCode(t, s.write(peerB, "prov-session", []byte{2}), "InProgress")
	s.disconnected(peerA.device)
	if err := s.write(peerB, "prov-session", []byte{2}); err != nil {
		t.Fatal(err)
	}
}
