package netprov

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/0xbytejay/go-netprov/internal/pb"
	"github.com/0xbytejay/go-netprov/security"
	"github.com/0xbytejay/go-netprov/wifi"
	"github.com/0xbytejay/go-netprov/wifi/mock"
	"google.golang.org/protobuf/proto"
)

type reviewBackend struct {
	scan    func(context.Context) ([]wifi.AccessPoint, error)
	connect func(context.Context, wifi.Config) error
	status  func(context.Context) (wifi.Status, error)
	reset   func(context.Context) error
}

func (b reviewBackend) Scan(ctx context.Context) ([]wifi.AccessPoint, error) {
	if b.scan != nil {
		return b.scan(ctx)
	}
	return nil, nil
}

func (b reviewBackend) Connect(ctx context.Context, cfg wifi.Config) error {
	if b.connect != nil {
		return b.connect(ctx, cfg)
	}
	return errors.New("unexpected review test connection")
}

func (b reviewBackend) Status(ctx context.Context) (wifi.Status, error) {
	if b.status != nil {
		return b.status(ctx)
	}
	return wifi.Status{State: wifi.Disconnected}, nil
}

func (b reviewBackend) Reset(ctx context.Context) error {
	if b.reset != nil {
		return b.reset(ctx)
	}
	return nil
}

func newReviewManager(t *testing.T, cfg Config) *Manager {
	t.Helper()
	if cfg.Backend == nil {
		cfg.Backend = reviewBackend{}
	}
	cfg.AllowInsecure = true
	m, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m
}

func reviewMessage(t *testing.T, in proto.Message) []byte {
	t.Helper()
	data, err := proto.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func reviewRequest(t *testing.T, m *Manager, id, endpoint string, in, out proto.Message) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	data, err := m.Handle(ctx, id, endpoint, reviewMessage(t, in))
	if err != nil {
		t.Fatal(err)
	}
	if out != nil {
		if err := proto.Unmarshal(data, out); err != nil {
			t.Fatal(err)
		}
	}
}

func reviewHandshake(t *testing.T, m *Manager, id string) {
	t.Helper()
	reviewRequest(t, m, id, "prov-session", &pb.SessionData{Proto: &pb.SessionData_Sec0{
		Sec0: &pb.Sec0Payload{Payload: &pb.Sec0Payload_Sc{Sc: &pb.S0SessionCmd{}}},
	}}, nil)
}

func reviewSet(t *testing.T, m *Manager, id, ssid string) pb.Status {
	t.Helper()
	resp := &pb.NetworkConfigPayload{}
	reviewRequest(t, m, id, "prov-config", &pb.NetworkConfigPayload{
		Msg:     pb.NetworkConfigMsgType_TypeCmdSetWifiConfig,
		Payload: &pb.NetworkConfigPayload_CmdSetWifiConfig{CmdSetWifiConfig: &pb.CmdSetWifiConfig{Ssid: []byte(ssid)}},
	}, resp)
	return resp.GetRespSetWifiConfig().GetStatus()
}

func reviewApply(t *testing.T, m *Manager, id string) pb.Status {
	t.Helper()
	resp := &pb.NetworkConfigPayload{}
	reviewRequest(t, m, id, "prov-config", &pb.NetworkConfigPayload{
		Msg:     pb.NetworkConfigMsgType_TypeCmdApplyWifiConfig,
		Payload: &pb.NetworkConfigPayload_CmdApplyWifiConfig{CmdApplyWifiConfig: &pb.CmdApplyWifiConfig{}},
	}, resp)
	return resp.GetRespApplyWifiConfig().GetStatus()
}

func reviewStatus(t *testing.T, m *Manager, id string) *pb.RespGetWifiStatus {
	t.Helper()
	resp := &pb.NetworkConfigPayload{}
	reviewRequest(t, m, id, "prov-config", &pb.NetworkConfigPayload{
		Payload: &pb.NetworkConfigPayload_CmdGetWifiStatus{CmdGetWifiStatus: &pb.CmdGetWifiStatus{}},
	}, resp)
	return resp.GetRespGetWifiStatus()
}

func reviewWait(t *testing.T, signal <-chan struct{}) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for review backend")
	}
}

func TestReviewRejectedConfigClearsPreviousConfig(t *testing.T) {
	m := newReviewManager(t, Config{})
	reviewHandshake(t, m, "phone")
	if got := reviewSet(t, m, "phone", "valid"); got != pb.Status_Success {
		t.Fatalf("set status = %v", got)
	}
	if got := reviewSet(t, m, "phone", ""); got != pb.Status_InvalidArgument {
		t.Fatalf("invalid set status = %v", got)
	}
	if got := reviewApply(t, m, "phone"); got != pb.Status_InvalidArgument {
		t.Fatalf("apply reused a rejected configuration: %v", got)
	}
}

func TestReviewResetWaitsForConnectAndInvalidatesOtherSessions(t *testing.T) {
	started, canceled, finish := make(chan struct{}), make(chan struct{}), make(chan struct{})
	resetStarted, resetFinish := make(chan struct{}), make(chan struct{})
	m := newReviewManager(t, Config{Backend: reviewBackend{
		connect: func(ctx context.Context, _ wifi.Config) error {
			close(started)
			<-ctx.Done()
			close(canceled)
			<-finish
			return ctx.Err()
		},
		reset: func(_ context.Context) error {
			close(resetStarted)
			<-resetFinish
			return nil
		},
	}})
	for _, id := range []string{"phone-1", "phone-2", "phone-3"} {
		reviewHandshake(t, m, id)
	}
	if a, b := reviewSet(t, m, "phone-1", "first"), reviewSet(t, m, "phone-2", "old"); a != pb.Status_Success || b != pb.Status_Success {
		t.Fatalf("staging = %v/%v", a, b)
	}
	if got := reviewApply(t, m, "phone-1"); got != pb.Status_Success {
		t.Fatalf("apply status = %v", got)
	}
	reviewWait(t, started)
	if got := reviewApply(t, m, "phone-2"); got != pb.Status_InternalError {
		t.Fatalf("concurrent apply status = %v", got)
	}
	request := reviewMessage(t, &pb.NetworkCtrlPayload{
		Msg:     pb.NetworkCtrlMsgType_TypeCmdCtrlWifiReset,
		Payload: &pb.NetworkCtrlPayload_CmdCtrlWifiReset{CmdCtrlWifiReset: &pb.CmdCtrlWifiReset{}},
	})
	result := make(chan error, 1)
	go func() {
		data, err := m.Handle(context.Background(), "phone-3", "prov-ctrl", request)
		if err == nil {
			var resp pb.NetworkCtrlPayload
			err = proto.Unmarshal(data, &resp)
			if err == nil && resp.Status != pb.Status_Success {
				err = fmt.Errorf("reset status = %v", resp.Status)
			}
		}
		result <- err
	}()
	reviewWait(t, canceled)
	select {
	case <-resetStarted:
		t.Fatal("backend reset overlapped canceled connection work")
	default:
	}
	if got := reviewApply(t, m, "phone-2"); got != pb.Status_InvalidArgument {
		t.Fatalf("stale pending apply status = %v", got)
	}
	close(finish)
	reviewWait(t, resetStarted)
	if got := reviewSet(t, m, "phone-2", "during-reset"); got != pb.Status_InternalError {
		t.Fatalf("set during reset status = %v", got)
	}
	close(resetFinish)
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("reset did not complete")
	}
	if got := reviewApply(t, m, "phone-2"); got != pb.Status_InvalidArgument {
		t.Fatalf("apply after reset status = %v", got)
	}
}

func TestReviewCloseSessionInsideHandler(t *testing.T) {
	var m *Manager
	m = newReviewManager(t, Config{CustomEndpoints: []Endpoint{{Name: "close-me", UUID: 0xff54,
		Handler: func(_ context.Context, id string, _ []byte) ([]byte, error) {
			m.CloseSession(id)
			return []byte("discarded"), nil
		},
	}}})
	reviewHandshake(t, m, "phone")
	result := make(chan error, 1)
	go func() {
		_, err := m.Handle(context.Background(), "phone", "close-me", nil)
		result <- err
	}()
	select {
	case err := <-result:
		if !errors.Is(err, ErrSession) && !errors.Is(err, context.Canceled) {
			t.Fatalf("closed handler returned %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("CloseSession deadlocked inside handler")
	}
	reviewHandshake(t, m, "phone")
}

func TestReviewCloseCancelsInFlightHandler(t *testing.T) {
	started, finished := make(chan struct{}), make(chan struct{})
	m := newReviewManager(t, Config{CustomEndpoints: []Endpoint{{Name: "hold", UUID: 0xff54,
		Handler: func(ctx context.Context, _ string, _ []byte) ([]byte, error) {
			close(started)
			<-ctx.Done()
			close(finished)
			return nil, ctx.Err()
		},
	}}})
	reviewHandshake(t, m, "phone")
	go func() { _, _ = m.Handle(context.Background(), "phone", "hold", nil) }()
	reviewWait(t, started)
	closed := make(chan struct{})
	go func() { _ = m.Close(); close(closed) }()
	reviewWait(t, closed)
	reviewWait(t, finished)
}

func TestReviewBadHandshakeReleasesSessionSlot(t *testing.T) {
	m := newReviewManager(t, Config{MaxSessions: 1})
	if _, err := m.Handle(context.Background(), "rejected", "prov-session", nil); err == nil {
		t.Fatal("expected invalid handshake")
	}
	reviewHandshake(t, m, "another-phone")
	if _, err := m.Handle(context.Background(), "rejected", "prov-config", nil); !errors.Is(err, ErrSession) {
		t.Fatalf("unauthenticated session returned %v", err)
	}
}

func TestReviewIdleTTLDoesNotExpireAnActiveHandler(t *testing.T) {
	started, finish := make(chan struct{}), make(chan struct{})
	m := newReviewManager(t, Config{SessionTimeout: time.Minute, MaxSessions: 2,
		CustomEndpoints: []Endpoint{{Name: "hold", UUID: 0xff54,
			Handler: func(_ context.Context, _ string, _ []byte) ([]byte, error) {
				close(started)
				<-finish
				return nil, nil
			},
		}},
	})
	reviewHandshake(t, m, "phone-1")
	result := make(chan error, 1)
	go func() {
		_, err := m.Handle(context.Background(), "phone-1", "hold", nil)
		result <- err
	}()
	reviewWait(t, started)
	m.mu.Lock()
	s := m.sessions["phone-1"]
	s.last = time.Now().Add(-2 * time.Minute)
	m.mu.Unlock()
	reviewHandshake(t, m, "phone-2")
	close(finish)
	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("active handler was expired: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("active handler did not return")
	}
	m.mu.Lock()
	s.last = time.Now().Add(-2 * time.Minute)
	m.mu.Unlock()
	if _, err := m.Handle(context.Background(), "phone-1", "prov-config", nil); !errors.Is(err, ErrSession) {
		t.Fatalf("expired idle session returned %v", err)
	}
}

func TestReviewStatusRecoversAfterFailedConnect(t *testing.T) {
	status := wifi.Status{State: wifi.Connected, IPv4Address: "192.0.2.7"}
	m := newReviewManager(t, Config{Backend: reviewBackend{status: func(_ context.Context) (wifi.Status, error) {
		return status, nil
	}}})
	reviewHandshake(t, m, "phone")
	m.mu.Lock()
	m.connectErr = &wifi.ConnectionError{Reason: wifi.NetworkNotFound, Err: errors.New("prior failed activation")}
	m.mu.Unlock()
	if got := reviewStatus(t, m, "phone"); got.WifiStaState != pb.WifiStationState_Connected || got.GetWifiConnected().Ip4Addr != status.IPv4Address {
		t.Fatalf("status masked an active link: %v", got)
	}
	status.State = wifi.Disconnected
	if got := reviewStatus(t, m, "phone"); got.WifiStaState != pb.WifiStationState_Disconnected {
		t.Fatalf("stale connect error resurfaced: %v", got)
	}
}

func TestReviewOversizedScanPageKeepsSessionUsable(t *testing.T) {
	points := make([]wifi.AccessPoint, 8)
	for i := range points {
		points[i] = wifi.AccessPoint{SSID: bytes.Repeat([]byte{'A' + byte(i)}, 32), BSSID: []byte{2, 0, 0, 0, 0, byte(i)}, Channel: 6, RSSI: -45}
	}
	m := newReviewManager(t, Config{MaxMessageSize: 192, Backend: reviewBackend{scan: func(_ context.Context) ([]wifi.AccessPoint, error) {
		return points, nil
	}}})
	reviewHandshake(t, m, "phone")
	resp := &pb.NetworkScanPayload{}
	reviewRequest(t, m, "phone", "prov-scan", &pb.NetworkScanPayload{Payload: &pb.NetworkScanPayload_CmdScanWifiStart{
		CmdScanWifiStart: &pb.CmdScanWifiStart{Blocking: true},
	}}, resp)
	if resp.Status != pb.Status_Success {
		t.Fatalf("scan status = %v", resp.Status)
	}
	reviewRequest(t, m, "phone", "prov-scan", &pb.NetworkScanPayload{
		Msg:     pb.NetworkScanMsgType_TypeCmdScanWifiResult,
		Payload: &pb.NetworkScanPayload_CmdScanWifiResult{CmdScanWifiResult: &pb.CmdScanWifiResult{Count: 8}},
	}, resp)
	if resp.Status != pb.Status_InvalidArgument || len(resp.GetRespScanWifiResult().GetEntries()) != 0 {
		t.Fatalf("oversized results status = %v", resp.Status)
	}
	if got := reviewStatus(t, m, "phone"); got.Status != pb.Status_Success {
		t.Fatalf("the session became unusable: %v", got)
	}
}

func TestReviewManagerCopiesAndPreparesSecurityCredentials(t *testing.T) {
	salt := []byte{1, 2, 3, 4}
	original := bytes.Clone(salt)
	verifier, err := security.GenerateVerifierWithSalt("test", "test-password", salt)
	if err != nil {
		t.Fatal(err)
	}
	fromPassword := newReviewManager(t, Config{Security: security.Config{
		Version: security.Version2, Username: "test", Password: "test-password", Salt: salt,
	}})
	fromVerifier := newReviewManager(t, Config{Security: security.Config{
		Version: security.Version2, Username: "test", Salt: salt, Verifier: verifier,
	}})
	wantVerifier := bytes.Clone(verifier)
	clear(salt)
	clear(verifier)
	for _, m := range []*Manager{fromPassword, fromVerifier} {
		if m.cfg.Security.Password != "" || !bytes.Equal(m.cfg.Security.Salt, original) || !bytes.Equal(m.cfg.Security.Verifier, wantVerifier) {
			t.Fatal("manager did not retain independent verifier credentials")
		}
	}
}

func TestReviewMockCancelAndChannel(t *testing.T) {
	b := mock.New()
	cfg := wifi.Config{SSID: []byte("GoNetProv-Demo"), Passphrase: "test-password"}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- b.Connect(ctx, cfg) }()
	deadline := time.Now().Add(time.Second)
	for {
		status, err := b.Status(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if status.State == wifi.Connecting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("mock did not enter Connecting")
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	if err := <-errCh; !errors.Is(err, context.Canceled) {
		t.Fatalf("mock Connect returned %v", err)
	}
	if status, err := b.Status(context.Background()); err != nil || status.State != wifi.Disconnected {
		t.Fatalf("mock after cancel = %v, %v", status.State, err)
	}
	cfg.Channel = 11
	var failure *wifi.ConnectionError
	if err := b.Connect(context.Background(), cfg); !errors.As(err, &failure) || failure.Reason != wifi.NetworkNotFound {
		t.Fatalf("mock ignored the requested channel: %v", err)
	}
}

func TestReviewOversizedHandshakeResponseReleasesSession(t *testing.T) {
	m := newReviewManager(t, Config{MaxMessageSize: 192, MaxSessions: 1, Security: security.Config{
		Version: security.Version2, Username: "test", Password: "test-password",
		Salt: bytes.Repeat([]byte{1}, 192),
	}})
	request := reviewMessage(t, &pb.SessionData{SecVer: pb.SecSchemeVersion_SecScheme2,
		Proto: &pb.SessionData_Sec2{Sec2: &pb.Sec2Payload{Payload: &pb.Sec2Payload_Sc0{Sc0: &pb.S2SessionCmd0{
			ClientUsername: []byte("test"), ClientPubkey: []byte{5},
		}}}},
	})
	for _, id := range []string{"phone-1", "phone-2"} {
		data, err := m.Handle(context.Background(), id, "prov-session", request)
		if len(data) != 0 || err == nil || !strings.Contains(err.Error(), "handshake response is too large") {
			t.Fatalf("handshake returned %d bytes, error %v", len(data), err)
		}
	}
}

func TestReviewActivationEventRedactsBackendCredentials(t *testing.T) {
	const secret = "mock-backend-error-credential"
	m := newReviewManager(t, Config{Backend: reviewBackend{connect: func(_ context.Context, _ wifi.Config) error {
		return &wifi.ConnectionError{Reason: wifi.AuthenticationFailed, Err: errors.New(secret)}
	}}})
	reviewHandshake(t, m, "phone")
	if a, b := reviewSet(t, m, "phone", "network"), reviewApply(t, m, "phone"); a != pb.Status_Success || b != pb.Status_Success {
		t.Fatalf("set/apply status = %v/%v", a, b)
	}
	deadline := time.After(2 * time.Second)
	for {
		select {
		case event := <-m.Events():
			if event.Type != "wifi-failed" {
				continue
			}
			var failure *wifi.ConnectionError
			if !errors.As(event.Err, &failure) || failure.Reason != wifi.AuthenticationFailed || strings.Contains(event.Err.Error(), secret) {
				t.Fatal("event disclosed the backend error body or lost the failure classification")
			}
			return
		case <-deadline:
			t.Fatal("did not receive Wi-Fi failure event")
		}
	}
}

func TestReviewRejectingEncryptedRequestDiscardsSession(t *testing.T) {
	m := newReviewManager(t, Config{MaxMessageSize: 192})
	for _, test := range []struct {
		endpoint string
		request  []byte
	}{
		{"prov-config", make([]byte, 193)},
		{"unknown-endpoint", nil},
	} {
		reviewHandshake(t, m, "phone")
		if _, err := m.Handle(context.Background(), "phone", test.endpoint, test.request); err == nil {
			t.Fatalf("%s request was not rejected", test.endpoint)
		}
		if _, err := m.Handle(context.Background(), "phone", "prov-config", nil); !errors.Is(err, ErrSession) {
			t.Fatalf("used session survived rejection: %v", err)
		}
	}
}

func TestReviewOfficialEmptyCommandPayloads(t *testing.T) {
	m := newReviewManager(t, Config{})
	reviewHandshake(t, m, "phone")
	status := &pb.NetworkConfigPayload{}
	reviewRequest(t, m, "phone", "prov-config", &pb.NetworkConfigPayload{}, status)
	if got := status.GetRespGetWifiStatus(); got == nil || got.WifiStaState != pb.WifiStationState_Disconnected {
		t.Fatalf("empty GetWifiStatus failed: %v", status)
	}
	reviewRequest(t, m, "phone", "prov-config", &pb.NetworkConfigPayload{Msg: pb.NetworkConfigMsgType_TypeCmdApplyWifiConfig}, status)
	if got := status.GetRespApplyWifiConfig(); got == nil || got.Status != pb.Status_InvalidArgument {
		t.Fatalf("empty ApplyWifiConfig failed: %v", status)
	}
	for _, command := range []pb.NetworkCtrlMsgType{pb.NetworkCtrlMsgType_TypeCmdCtrlWifiReset, pb.NetworkCtrlMsgType_TypeCmdCtrlWifiReprov} {
		response := &pb.NetworkCtrlPayload{}
		reviewRequest(t, m, "phone", "prov-ctrl", &pb.NetworkCtrlPayload{Msg: command}, response)
		if response.Status != pb.Status_Success || response.Msg != command+1 {
			t.Fatalf("empty %v failed: %v", command, response)
		}
	}
	scan := &pb.NetworkScanPayload{}
	reviewRequest(t, m, "phone", "prov-scan", &pb.NetworkScanPayload{Msg: pb.NetworkScanMsgType_TypeCmdScanWifiStatus}, scan)
	if scan.Status != pb.Status_Success || scan.GetRespScanWifiStatus() == nil {
		t.Fatalf("empty ScanWifiStatus failed: %v", scan)
	}
}
