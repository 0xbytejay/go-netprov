package netprov_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	netprov "github.com/0xbytejay/go-netprov"
	"github.com/0xbytejay/go-netprov/internal/pb"
	"github.com/0xbytejay/go-netprov/security"
	"github.com/0xbytejay/go-netprov/wifi"
	"github.com/0xbytejay/go-netprov/wifi/mock"
	"google.golang.org/protobuf/proto"
)

func testManager(t *testing.T, backend wifi.Backend, options ...func(*netprov.Config)) *netprov.Manager {
	t.Helper()
	cfg := netprov.Config{Backend: backend, Security: security.Config{Version: 0}, AllowInsecure: true}
	for _, option := range options {
		option(&cfg)
	}
	m, err := netprov.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	return m
}

func wire(t *testing.T, m *netprov.Manager, session, endpoint string, req, resp proto.Message) {
	t.Helper()
	data, err := proto.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	data, err = m.Handle(context.Background(), session, endpoint, data)
	if err != nil {
		t.Fatalf("%s: %v", endpoint, err)
	}
	if err = proto.Unmarshal(data, resp); err != nil {
		t.Fatalf("decode %s: %v", endpoint, err)
	}
}

func establish(t *testing.T, m *netprov.Manager, id string) {
	t.Helper()
	var response pb.SessionData
	wire(t, m, id, "prov-session", &pb.SessionData{SecVer: pb.SecSchemeVersion_SecScheme0,
		Proto: &pb.SessionData_Sec0{Sec0: &pb.Sec0Payload{Payload: &pb.Sec0Payload_Sc{Sc: &pb.S0SessionCmd{}}}}}, &response)
	if response.GetSec0().GetSr() == nil || response.GetSec0().GetSr().Status != pb.Status_Success {
		t.Fatalf("unexpected handshake: %v", &response)
	}
}

func setConfig(t *testing.T, m *netprov.Manager, id string, cfg wifi.Config) pb.Status {
	t.Helper()
	var response pb.NetworkConfigPayload
	wire(t, m, id, "prov-config", &pb.NetworkConfigPayload{Msg: pb.NetworkConfigMsgType_TypeCmdSetWifiConfig,
		Payload: &pb.NetworkConfigPayload_CmdSetWifiConfig{CmdSetWifiConfig: &pb.CmdSetWifiConfig{
			Ssid: cfg.SSID, Passphrase: []byte(cfg.Passphrase), Bssid: cfg.BSSID, Channel: cfg.Channel}}}, &response)
	if response.Msg != pb.NetworkConfigMsgType_TypeRespSetWifiConfig || response.GetRespSetWifiConfig() == nil {
		t.Fatalf("unexpected SetWifiConfig response: %v", &response)
	}
	return response.GetRespSetWifiConfig().Status
}

func applyConfig(t *testing.T, m *netprov.Manager, id string) pb.Status {
	t.Helper()
	var response pb.NetworkConfigPayload
	wire(t, m, id, "prov-config", &pb.NetworkConfigPayload{Msg: pb.NetworkConfigMsgType_TypeCmdApplyWifiConfig,
		Payload: &pb.NetworkConfigPayload_CmdApplyWifiConfig{CmdApplyWifiConfig: &pb.CmdApplyWifiConfig{}}}, &response)
	return response.GetRespApplyWifiConfig().Status
}

func getStatus(t *testing.T, m *netprov.Manager, id string) *pb.RespGetWifiStatus {
	t.Helper()
	var response pb.NetworkConfigPayload
	wire(t, m, id, "prov-config", &pb.NetworkConfigPayload{Msg: pb.NetworkConfigMsgType_TypeCmdGetWifiStatus,
		Payload: &pb.NetworkConfigPayload_CmdGetWifiStatus{CmdGetWifiStatus: &pb.CmdGetWifiStatus{}}}, &response)
	return response.GetRespGetWifiStatus()
}

func TestAuthenticationAndPublicMetadata(t *testing.T) {
	if _, err := netprov.New(netprov.Config{Backend: mock.New()}); err == nil {
		t.Fatal("Security 0 accepted without opt-in")
	}
	if _, err := netprov.New(netprov.Config{Backend: mock.New(), Security: security.Config{Version: 1}}); err == nil {
		t.Fatal("Security 1 accepted without PoP opt-in")
	}
	m := testManager(t, mock.New())
	data, err := m.Handle(context.Background(), "", "proto-ver", []byte("ESP"))
	if err != nil {
		t.Fatal(err)
	}
	var version struct {
		Prov struct {
			Ver      string   `json:"ver"`
			Security uint32   `json:"sec_ver"`
			Cap      []string `json:"cap"`
		} `json:"prov"`
	}
	if err = json.Unmarshal(data, &version); err != nil || version.Prov.Ver != "v1.1" || version.Prov.Security != 0 {
		t.Fatalf("invalid version response: %s (%v)", data, err)
	}
	data[0] = 0
	if !json.Valid(m.VersionInfo()) {
		t.Fatal("caller could mutate manager metadata")
	}
	for _, endpoint := range []string{"prov-config", "prov-scan", "prov-ctrl"} {
		if _, err := m.Handle(context.Background(), "untrusted", endpoint, nil); !errors.Is(err, netprov.ErrSession) {
			t.Fatalf("unauthenticated %s: %v", endpoint, err)
		}
	}
	if _, err := m.Handle(context.Background(), "untrusted", "unknown", nil); !errors.Is(err, netprov.ErrEndpoint) {
		t.Fatalf("unknown endpoint: %v", err)
	}
}

func TestPendingCredentialsBelongToClient(t *testing.T) {
	ssid := []byte{'t', 0, 0xff, 's'}
	b := mock.New(mock.Network{AccessPoint: wifi.AccessPoint{SSID: ssid, BSSID: []byte{2, 1, 2, 3, 4, 5}, Channel: 11, AuthMode: wifi.WPA2PSK}, Passphrase: "dummy-password"})
	m := testManager(t, b)
	establish(t, m, "alice")
	establish(t, m, "bob")
	if status := setConfig(t, m, "alice", wifi.Config{SSID: ssid, Passphrase: "dummy-password"}); status != pb.Status_Success {
		t.Fatal(status)
	}
	if status := applyConfig(t, m, "bob"); status != pb.Status_InvalidArgument {
		t.Fatalf("Bob applied Alice's credentials: %v", status)
	}
	if status := applyConfig(t, m, "alice"); status != pb.Status_Success {
		t.Fatal(status)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		status := getStatus(t, m, "alice")
		if status.WifiStaState == pb.WifiStationState_Connected {
			if status.Status != pb.Status_Success || !bytes.Equal(status.GetWifiConnected().Ssid, ssid) || status.GetWifiConnected().Ip4Addr != "192.0.2.10" {
				t.Fatalf("connected metadata: %v", status)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("never connected: %v", status)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if status := applyConfig(t, m, "alice"); status != pb.Status_InvalidArgument {
		t.Fatalf("credentials reusable after apply: %v", status)
	}
}

func TestScanBoundsAndSessionStillUsable(t *testing.T) {
	m := testManager(t, mock.New())
	establish(t, m, "scanner")
	var start pb.NetworkScanPayload
	wire(t, m, "scanner", "prov-scan", &pb.NetworkScanPayload{Msg: pb.NetworkScanMsgType_TypeCmdScanWifiStart,
		Payload: &pb.NetworkScanPayload_CmdScanWifiStart{CmdScanWifiStart: &pb.CmdScanWifiStart{Blocking: true}}}, &start)
	for _, input := range []struct{ start, count uint32 }{{0, 1}, {1, 0}, {0, ^uint32(0)}, {^uint32(0), 2}} {
		var result pb.NetworkScanPayload
		wire(t, m, "scanner", "prov-scan", &pb.NetworkScanPayload{Msg: pb.NetworkScanMsgType_TypeCmdScanWifiResult,
			Payload: &pb.NetworkScanPayload_CmdScanWifiResult{CmdScanWifiResult: &pb.CmdScanWifiResult{StartIndex: input.start, Count: input.count}}}, &result)
		if input.start <= 1 && input.count <= 1-input.start {
			if result.Status != pb.Status_Success || len(result.GetRespScanWifiResult().Entries) != int(input.count) {
				t.Fatalf("valid range: %v", &result)
			}
		} else if result.Status != pb.Status_InvalidArgument {
			t.Fatalf("out-of-range request: %v", &result)
		}
	}
	if status := getStatus(t, m, "scanner"); status.Status != pb.Status_Success {
		t.Fatal(status)
	}
}

func TestCustomEndpointAuthenticationAndDisconnect(t *testing.T) {
	m := testManager(t, mock.New(), func(cfg *netprov.Config) {
		cfg.CustomEndpoints = []netprov.Endpoint{{Name: "echo", UUID: 0xff54, Handler: func(_ context.Context, id string, data []byte) ([]byte, error) {
			return append([]byte(id+":"), data...), nil
		}}}
	})
	if _, err := m.Handle(context.Background(), "phone", "echo", []byte("hello")); !errors.Is(err, netprov.ErrSession) {
		t.Fatal(err)
	}
	establish(t, m, "phone")
	response, err := m.Handle(context.Background(), "phone", "echo", []byte("hello"))
	if err != nil || string(response) != "phone:hello" {
		t.Fatalf("%q, %v", response, err)
	}
	m.CloseSession("phone")
	if _, err := m.Handle(context.Background(), "phone", "echo", nil); !errors.Is(err, netprov.ErrSession) {
		t.Fatal(err)
	}
	establish(t, m, "phone")
	if status := getStatus(t, m, "phone"); status.Status != pb.Status_Success {
		t.Fatal(status)
	}
}
