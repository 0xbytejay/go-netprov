package netprov

import (
	"context"
	"errors"
	"time"

	"github.com/0xbytejay/go-netprov/internal/pb"
	"github.com/0xbytejay/go-netprov/wifi"
	"google.golang.org/protobuf/proto"
)

func (m *Manager) handleConfig(ctx context.Context, s *session, data []byte) ([]byte, error) {
	var req pb.NetworkConfigPayload
	if err := proto.Unmarshal(data, &req); err != nil {
		return nil, errors.New("invalid network configuration protobuf")
	}
	resp := &pb.NetworkConfigPayload{Msg: req.Msg + 1}
	switch req.Msg {
	case pb.NetworkConfigMsgType_TypeCmdGetWifiStatus:
		if req.Payload != nil && req.GetCmdGetWifiStatus() == nil {
			return nil, errors.New("unexpected Wi-Fi status payload")
		}
		resp.Payload = &pb.NetworkConfigPayload_RespGetWifiStatus{RespGetWifiStatus: m.wifiStatus(ctx)}
	case pb.NetworkConfigMsgType_TypeCmdSetWifiConfig:
		input := req.GetCmdSetWifiConfig()
		if input == nil {
			return nil, errors.New("missing Wi-Fi configuration")
		}
		cfg := wifi.Config{SSID: append([]byte(nil), input.Ssid...), Passphrase: string(input.Passphrase), BSSID: append([]byte(nil), input.Bssid...), Channel: input.Channel}
		payload := &pb.RespSetWifiConfig{Status: pb.Status_Success}
		s.pending = nil
		if cfg.Validate() != nil {
			payload.Status = pb.Status_InvalidArgument
		} else {
			m.mu.Lock()
			if m.closed || m.resetting {
				payload.Status = pb.Status_InternalError
			} else {
				s.pending, s.pendingGeneration = &cfg, m.configGeneration
			}
			m.mu.Unlock()
		}
		resp.Payload = &pb.NetworkConfigPayload_RespSetWifiConfig{RespSetWifiConfig: payload}
	case pb.NetworkConfigMsgType_TypeCmdApplyWifiConfig:
		if req.Payload != nil && req.GetCmdApplyWifiConfig() == nil {
			return nil, errors.New("unexpected Wi-Fi apply payload")
		}
		payload := &pb.RespApplyWifiConfig{Status: pb.Status_Success}
		if s.pending == nil {
			payload.Status = pb.Status_InvalidArgument
		} else {
			payload.Status = m.startConnection(*s.pending, s.pendingGeneration)
			if payload.Status != pb.Status_InternalError {
				s.pending = nil
			}
		}
		resp.Payload = &pb.NetworkConfigPayload_RespApplyWifiConfig{RespApplyWifiConfig: payload}
	default:
		return nil, errors.New("unsupported network configuration command")
	}
	return proto.Marshal(resp)
}

func (m *Manager) wifiStatus(ctx context.Context) *pb.RespGetWifiStatus {
	m.mu.Lock()
	connecting, attempt := m.connecting, m.connectAttempt
	m.mu.Unlock()
	payload := &pb.RespGetWifiStatus{Status: pb.Status_Success, WifiStaState: pb.WifiStationState_Connecting}
	if connecting {
		return payload
	}
	ctx, cancel := context.WithTimeout(ctx, m.cfg.OperationTimeout)
	defer cancel()
	status, err := m.cfg.Backend.Status(ctx)
	m.mu.Lock()
	connecting, connectErr := m.connecting, m.connectErr
	if err == nil && status.State == wifi.Connected && !connecting && attempt == m.connectAttempt {
		m.connectErr = nil
	}
	m.mu.Unlock()
	if connecting {
		return payload
	}
	if err == nil && status.State == wifi.Connected {
		payload.WifiStaState = pb.WifiStationState_Connected
		payload.State = &pb.RespGetWifiStatus_WifiConnected{WifiConnected: &pb.WifiConnectedState{
			Ip4Addr: status.IPv4Address, AuthMode: pb.WifiAuthMode(status.AuthMode), Ssid: status.SSID, Bssid: status.BSSID, Channel: status.Channel}}
		return payload
	}
	if err == nil && status.State == wifi.Connecting {
		return payload
	}
	if connectErr != nil {
		var failure *wifi.ConnectionError
		reason := wifi.UnknownFailure
		if errors.As(connectErr, &failure) {
			reason = failure.Reason
		}
		if reason == wifi.UnknownFailure && err == nil && status.State == wifi.ConnectionFailed {
			reason = status.Failure
		}
		setFailure(payload, reason)
	} else if err != nil {
		payload.Status = pb.Status_InternalError
		payload.WifiStaState = pb.WifiStationState_Disconnected
	} else if status.State == wifi.ConnectionFailed {
		setFailure(payload, status.Failure)
	} else {
		payload.WifiStaState = pb.WifiStationState_Disconnected
	}
	return payload
}

func setFailure(payload *pb.RespGetWifiStatus, reason wifi.FailureReason) {
	payload.WifiStaState = pb.WifiStationState_ConnectionFailed
	switch reason {
	case wifi.AuthenticationFailed:
		payload.State = &pb.RespGetWifiStatus_WifiFailReason{WifiFailReason: pb.WifiConnectFailedReason_AuthError}
	case wifi.NetworkNotFound:
		payload.State = &pb.RespGetWifiStatus_WifiFailReason{WifiFailReason: pb.WifiConnectFailedReason_WifiNetworkNotFound}
	default:
		// The wire format has only authentication and network-not-found reasons.
		payload.Status = pb.Status_InternalError
	}
}

func (m *Manager) startConnection(cfg wifi.Config, generation uint64) pb.Status {
	m.mu.Lock()
	if generation != m.configGeneration {
		m.mu.Unlock()
		return pb.Status_InvalidArgument
	}
	if m.closed || m.connecting || m.resetting {
		m.mu.Unlock()
		return pb.Status_InternalError
	}
	m.connecting = true
	m.connectErr = nil
	m.connectAttempt++
	ctx, cancel := context.WithTimeout(m.ctx, m.cfg.OperationTimeout)
	m.connectCancel = cancel
	done := make(chan struct{})
	m.connectDone = done
	m.emitLocked(Event{Type: "wifi-connecting", State: wifi.Connecting})
	m.mu.Unlock()
	go func() {
		defer cancel()
		err := publicConnectError(m.cfg.Backend.Connect(ctx, cfg))
		event := Event{Type: "wifi-connected", State: wifi.Connected}
		if err != nil {
			event = Event{Type: "wifi-failed", State: wifi.ConnectionFailed, Err: err}
		}
		m.mu.Lock()
		m.connecting = false
		m.connectCancel = nil
		m.connectDone = nil
		if m.configGeneration == generation {
			m.connectErr = err
			m.emitLocked(event)
		}
		close(done)
		m.mu.Unlock()
	}()
	return pb.Status_Success
}

func publicConnectError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, context.Canceled) {
		return context.Canceled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return context.DeadlineExceeded
	}
	// A user-supplied backend can include the Wi-Fi passphrase in an
	// error. Retain its classification without exposing that error body.
	redacted := errors.New("Wi-Fi backend activation failed")
	var failure *wifi.ConnectionError
	if errors.As(err, &failure) && failure != nil {
		return &wifi.ConnectionError{Reason: failure.Reason, Err: redacted}
	}
	return redacted
}

type scanOperation struct {
	done chan struct{}
	err  error
}

func (m *Manager) startScan() (*scanOperation, error) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, ErrClosed
	}
	if m.scanning {
		scan := m.scan
		m.mu.Unlock()
		return scan, nil
	}
	m.scanning = true
	m.scanErr = nil
	m.accessPoints = nil
	scan := &scanOperation{done: make(chan struct{})}
	m.scan = scan
	m.mu.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(m.ctx, m.cfg.OperationTimeout)
		defer cancel()
		points, err := m.cfg.Backend.Scan(ctx)
		points = append([]wifi.AccessPoint(nil), points...)
		for i := range points {
			points[i].SSID = append([]byte(nil), points[i].SSID...)
			points[i].BSSID = append([]byte(nil), points[i].BSSID...)
		}
		m.mu.Lock()
		m.accessPoints = points
		m.scanErr = err
		m.scanning = false
		scan.err = err
		close(scan.done)
		m.emitLocked(Event{Type: "scan-complete", Err: err})
		m.mu.Unlock()
	}()
	return scan, nil
}

func (m *Manager) handleScan(ctx context.Context, data []byte) ([]byte, error) {
	var req pb.NetworkScanPayload
	if err := proto.Unmarshal(data, &req); err != nil {
		return nil, errors.New("invalid scan protobuf")
	}
	resp := &pb.NetworkScanPayload{Msg: req.Msg + 1, Status: pb.Status_Success}
	switch req.Msg {
	case pb.NetworkScanMsgType_TypeCmdScanWifiStart:
		input := req.GetCmdScanWifiStart()
		if input == nil {
			return nil, errors.New("missing scan start command")
		}
		scan, err := m.startScan()
		if err != nil {
			return nil, err
		}
		if input.Blocking {
			select {
			case <-scan.done:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			if scan.err != nil {
				resp.Status = pb.Status_InternalError
			}
		}
		resp.Payload = &pb.NetworkScanPayload_RespScanWifiStart{RespScanWifiStart: &pb.RespScanWifiStart{}}
	case pb.NetworkScanMsgType_TypeCmdScanWifiStatus:
		if req.Payload != nil && req.GetCmdScanWifiStatus() == nil {
			return nil, errors.New("unexpected scan status payload")
		}
		m.mu.Lock()
		payload := &pb.RespScanWifiStatus{ScanFinished: !m.scanning, ResultCount: uint32(len(m.accessPoints))}
		err := m.scanErr
		m.mu.Unlock()
		if err != nil {
			resp.Status = pb.Status_InternalError
		}
		resp.Payload = &pb.NetworkScanPayload_RespScanWifiStatus{RespScanWifiStatus: payload}
	case pb.NetworkScanMsgType_TypeCmdScanWifiResult:
		input := req.GetCmdScanWifiResult()
		if input == nil {
			return nil, errors.New("missing scan results command")
		}
		m.mu.Lock()
		points := append([]wifi.AccessPoint(nil), m.accessPoints...)
		scanning, scanErr := m.scanning, m.scanErr
		m.mu.Unlock()
		payload := &pb.RespScanWifiResult{}
		start, count := uint64(input.StartIndex), uint64(input.Count)
		if scanning || scanErr != nil {
			resp.Status = pb.Status_InternalError
		} else if start > uint64(len(points)) || count > uint64(len(points))-start {
			resp.Status = pb.Status_InvalidArgument
		} else {
			for _, point := range points[start : start+count] {
				payload.Entries = append(payload.Entries, &pb.WiFiScanResult{Ssid: point.SSID, Bssid: point.BSSID, Channel: point.Channel, Rssi: point.RSSI, Auth: pb.WifiAuthMode(point.AuthMode)})
			}
		}
		resp.Payload = &pb.NetworkScanPayload_RespScanWifiResult{RespScanWifiResult: payload}
		limit := m.cfg.MaxMessageSize
		if m.cfg.Security.Version == 2 {
			limit -= 16 // AES-GCM authentication tag; the nonce is implicit.
		}
		if proto.Size(resp) > limit {
			resp.Status = pb.Status_InvalidArgument
			payload.Entries = nil
		}
	default:
		return nil, errors.New("unsupported scan command")
	}
	return proto.Marshal(resp)
}

func (m *Manager) handleControl(ctx context.Context, data []byte) ([]byte, error) {
	var req pb.NetworkCtrlPayload
	if err := proto.Unmarshal(data, &req); err != nil {
		return nil, errors.New("invalid control protobuf")
	}
	resp := &pb.NetworkCtrlPayload{Msg: req.Msg + 1, Status: pb.Status_Success}
	switch req.Msg {
	case pb.NetworkCtrlMsgType_TypeCmdCtrlWifiReset:
		if req.Payload != nil && req.GetCmdCtrlWifiReset() == nil {
			return nil, errors.New("unexpected reset payload")
		}
		resp.Payload = &pb.NetworkCtrlPayload_RespCtrlWifiReset{RespCtrlWifiReset: &pb.RespCtrlWifiReset{}}
	case pb.NetworkCtrlMsgType_TypeCmdCtrlWifiReprov:
		if req.Payload != nil && req.GetCmdCtrlWifiReprov() == nil {
			return nil, errors.New("unexpected reprovision payload")
		}
		resp.Payload = &pb.NetworkCtrlPayload_RespCtrlWifiReprov{RespCtrlWifiReprov: &pb.RespCtrlWifiReprov{}}
	default:
		return nil, errors.New("unsupported control command")
	}
	resetter, ok := m.cfg.Backend.(wifi.Resetter)
	if !ok {
		resp.Status = pb.Status_InvalidArgument
		return proto.Marshal(resp)
	}
	if err := m.resetWifi(ctx, resetter); err != nil {
		resp.Status = pb.Status_InternalError
	}
	return proto.Marshal(resp)
}

func (m *Manager) resetWifi(ctx context.Context, resetter wifi.Resetter) (err error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	if m.closed || m.resetting {
		m.mu.Unlock()
		return errors.New("Wi-Fi reset is not available")
	}
	m.resetting = true
	m.configGeneration++
	m.connectErr = nil
	done := m.connectDone
	if m.connectCancel != nil {
		m.connectCancel()
	}
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.resetting = false
		if err == nil {
			m.emitLocked(Event{Type: "wifi-reset", State: wifi.Disconnected})
		}
		m.mu.Unlock()
	}()
	if done != nil {
		select {
		case <-done:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return resetter.Reset(ctx)
}
