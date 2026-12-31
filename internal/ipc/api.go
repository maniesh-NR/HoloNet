// Package ipc defines the control-channel wire protocol between HoloNet
// frontends (Flutter, KMP, Qt) / holonetctl and the holonetd daemon.
//
// Transport: NDJSON JSON-RPC 2.0 over TCP 127.0.0.1:7977 (or a unix domain
// socket), with a bearer token read from <dataDir>/ipc-token. See
// docs/IPC_API.md for the normative description.
package ipc

import (
	"encoding/json"
	"time"

	"github.com/holonet/holonet/internal/config"
)

// DefaultTCPPort is the loopback TCP port holonetd listens on.
const DefaultTCPPort = 7977

// DefaultSocketName is the unix socket file name inside the data dir.
const DefaultSocketName = "holonetd.sock"

// TokenFileName is the file (inside the data dir) holding the auth token.
const TokenFileName = "ipc-token"

// ---- Method names (client -> daemon) ----
const (
	MethodPing             = "ping"
	MethodGetState         = "state.get"
	MethodConnect          = "session.connect"
	MethodDisconnect       = "session.disconnect"
	MethodListProfiles     = "profiles.list"
	MethodAddProfile       = "profiles.add"
	MethodRemoveProfile    = "profiles.remove"
	MethodRefreshProviders = "providers.refresh"
	MethodImportConfig     = "configs.import"
	MethodGetSettings      = "settings.get"
	MethodSetSettings      = "settings.set"
	MethodGetTraffic       = "stats.traffic"
	MethodAttachTun        = "tun.attach"
)

// MethodEvent is the method used for daemon->client notifications.
const MethodEvent = "event"

// Event names carried in EventParams.Name.
const (
	EventStateChanged    = "state.changed"
	EventTraffic         = "stats.traffic"
	EventLog             = "log.line"
	EventProfilesChanged = "profiles.changed"
)

// Request is a JSON-RPC 2.0 request.
type Request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      uint64          `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// Response is a JSON-RPC 2.0 response.
type Response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      uint64          `json:"id"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *Error          `json:"error,omitempty"`
}

// Notification is a JSON-RPC 2.0 notification (no ID).
type Notification struct {
	JSONRPC string          `json:"jsonrpc"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// Error is a JSON-RPC error object.
type Error struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return e.Message }

// JSON-RPC reserved codes plus HoloNet application codes.
const (
	CodeParseError     = -32700
	CodeInvalidRequest = -32600
	CodeMethodNotFound = -32601
	CodeInvalidParams  = -32602
	CodeInternalError  = -32603
	CodeAuthFailed     = -32001
	CodeEngineBusy     = -32002
	CodeProfileMissing = -32003
)

// ---- Payloads ----

// ConnectParams selects the profile to activate.
type ConnectParams struct {
	ProfileID string         `json:"profileId"`
	Overrides map[string]any `json:"overrides,omitempty"` // driver param overrides
}

// ImportParams imports external configuration payloads.
type ImportParams struct {
	Kind string `json:"kind"` // auto | uri | clash | v2ray | singbox | wireguard | file
	Data string `json:"data"` // payload text, or file path when Kind=="file"
}

// ImportResult reports imported profiles.
type ImportResult struct {
	Added    int              `json:"added"`
	Profiles []config.Profile `json:"profiles"`
}

// StatePayload describes the engine state.
type StatePayload struct {
	State      string    `json:"state"` // disconnected|connecting|connected|disconnecting|error
	ProfileID  string    `json:"profileId,omitempty"`
	Profile    string    `json:"profileName,omitempty"`
	Since      time.Time `json:"since,omitempty"`
	Error      string    `json:"error,omitempty"`
	Mode       string    `json:"mode,omitempty"` // vpn|proxy
	KillSwitch bool      `json:"killSwitch,omitempty"`
}

// PathStat is a per-physical-path traffic/health snapshot.
type PathStat struct {
	Iface     string  `json:"iface"`
	UpBytes   int64   `json:"upBytes"`
	DownBytes int64   `json:"downBytes"`
	RTTMS     float64 `json:"rttMs"`
	LossPct   float64 `json:"lossPct"`
	Intent    string  `json:"intent,omitempty"`
}

// TrafficPayload is a traffic accounting snapshot.
type TrafficPayload struct {
	UpBytes   int64      `json:"upBytes"`
	DownBytes int64      `json:"downBytes"`
	RateUp    float64    `json:"rateUp"` // bytes/sec (EWMA)
	RateDown  float64    `json:"rateDown"`
	Paths     []PathStat `json:"paths,omitempty"`
	Since     time.Time  `json:"since"`
}

// AttachTunParams hands a platform TUN file descriptor (Android VpnService)
// to the daemon.
type AttachTunParams struct {
	FD         int      `json:"fd"`
	MTU        int      `json:"mtu"`
	DNS        []string `json:"dns,omitempty"`
	Routes     []string `json:"routes,omitempty"` // CIDRs to claim
	BypassApps []string `json:"bypassApps,omitempty"`
}

// EventParams wraps a daemon notification.
type EventParams struct {
	Name    string          `json:"name"`
	Payload json.RawMessage `json:"payload,omitempty"`
	At      time.Time       `json:"at"`
}
