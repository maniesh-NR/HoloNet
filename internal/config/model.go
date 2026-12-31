// Package config defines HoloNet's persisted data model: application
// settings, connectable profiles, and the JSON store they live in.
//
// A Profile is the universal unit of "a place to connect to". Importers
// (Clash YAML, V2Ray JSON, sing-box JSON, share-link URIs, WireGuard
// configs) and providers (Opera, VPN Gate, WARP, ...) all produce Profiles
// whose Params use the canonical driver parameter registry documented in
// docs/ARCHITECTURE.md §6.
package config

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"time"
)

// Profile is one connectable entry (server + protocol + credentials).
type Profile struct {
	ID     string            `json:"id"`
	Name   string            `json:"name"`
	Source string            `json:"source"` // provider name, "manual", or "import:<format>"
	Driver string            `json:"driver"` // internal/proto driver tag
	Params map[string]any    `json:"params"`
	Meta   map[string]string `json:"meta,omitempty"` // country, latency, kind, ...
	Added  time.Time         `json:"added"`
}

// Validate checks mandatory fields.
func (p *Profile) Validate() error {
	if p.ID == "" {
		return errors.New("config: profile id is empty")
	}
	if p.Driver == "" {
		return fmt.Errorf("config: profile %q has no driver", p.Name)
	}
	if p.Params == nil {
		p.Params = map[string]any{}
	}
	return nil
}

// SplitTunnel controls per-app/domain/subnet routing.
type SplitTunnel struct {
	Enabled bool     `json:"enabled"`
	Mode    string   `json:"mode"`              // "exclude" | "include"
	Apps    []string `json:"apps,omitempty"`    // package names / executables
	Domains []string `json:"domains,omitempty"` // suffix match
	Subnets []string `json:"subnets,omitempty"` // CIDR
}

// FilterList is one ad/tracker blocking subscription.
type FilterList struct {
	Name    string   `json:"name"`
	URL     string   `json:"url,omitempty"`
	Enabled bool     `json:"enabled"`
	Rules   []string `json:"rules,omitempty"` // inline rules (local import)
}

// DNS configures the built-in resolver and blocking.
type DNS struct {
	Mode       string       `json:"mode"` // "system" | "custom" | "doh" | "dot"
	Servers    []string     `json:"servers,omitempty"`
	Blocklists []FilterList `json:"blocklists,omitempty"`
}

// BondPath describes one physical path available to the bonding engine.
type BondPath struct {
	Iface  string `json:"iface"`  // interface name; empty = auto-pick
	Intent string `json:"intent"` // interactive | streaming | bulk | any
	Weight int    `json:"weight,omitempty"`
}

// Bonding configures the Dual-Path Active Tuning engine (docs/BONDING.md).
type Bonding struct {
	Enabled            bool       `json:"enabled"`
	Mode               string     `json:"mode"` // stripe | hotstandby | mirror
	Primary            string     `json:"primary,omitempty"`
	Secondary          string     `json:"secondary,omitempty"`
	Paths              []BondPath `json:"paths,omitempty"`
	FECGroup           int        `json:"fecGroup,omitempty"` // data chunks per parity, 0 = off
	RTTProbeIntervalMS int        `json:"rttProbeIntervalMs,omitempty"`
}

// Settings is the application settings model.
type Settings struct {
	Theme       string      `json:"theme"` // system | dark | light
	Mode        string      `json:"mode"`  // vpn (system-wide TUN) | proxy (local proxy only)
	AutoConnect bool        `json:"autoConnect"`
	BypassLAN   bool        `json:"bypassLAN"`
	KillSwitch  bool        `json:"killSwitch"`
	ProxyListen string      `json:"proxyListen"` // local SOCKS5+HTTP mixed inbound
	MTU         int         `json:"mtu"`
	LogLevel    string      `json:"logLevel"` // debug | info | warn | error
	SplitTunnel SplitTunnel `json:"splitTunnel"`
	DNS         DNS         `json:"dns"`
	Bonding     Bonding     `json:"bonding"`
}

// DefaultSettings returns sane defaults.
func DefaultSettings() Settings {
	return Settings{
		Theme:       "system",
		Mode:        "vpn",
		BypassLAN:   true,
		ProxyListen: "127.0.0.1:2080",
		MTU:         1420,
		LogLevel:    "info",
		SplitTunnel: SplitTunnel{Mode: "exclude"},
		DNS:         DNS{Mode: "system"},
		Bonding:     Bonding{Mode: "hotstandby", FECGroup: 4, RTTProbeIntervalMS: 1000},
	}
}

// Normalize validates and fixes common mistakes in-place.
func Normalize(s *Settings) {
	switch s.Theme {
	case "dark", "light":
	default:
		s.Theme = "system"
	}
	switch s.Mode {
	case "proxy":
	default:
		s.Mode = "vpn"
	}
	switch s.Bonding.Mode {
	case "stripe", "mirror":
	default:
		s.Bonding.Mode = "hotstandby"
	}
	if s.MTU < 576 || s.MTU > 65535 {
		s.MTU = 1420
	}
	switch s.LogLevel {
	case "debug", "warn", "error":
	default:
		s.LogLevel = "info"
	}
	if s.ProxyListen == "" {
		s.ProxyListen = "127.0.0.1:2080"
	}
	if s.SplitTunnel.Mode != "include" {
		s.SplitTunnel.Mode = "exclude"
	}
	switch s.DNS.Mode {
	case "custom", "doh", "dot":
	default:
		s.DNS.Mode = "system"
	}
}

// NewID returns a random 16-hex-char identifier.
func NewID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return hex.EncodeToString(b[:])
}

// Dir returns the platform default data directory.
func Dir() string {
	if d := os.Getenv("HOLONET_DATA"); d != "" {
		return d
	}
	switch runtime.GOOS {
	case "windows":
		if ad := os.Getenv("AppData"); ad != "" {
			return filepath.Join(ad, "HoloNet")
		}
	case "darwin":
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, "Library", "Application Support", "HoloNet")
		}
	case "android":
		return "/data/local/tmp/holonet"
	default:
		if cd, err := os.UserConfigDir(); err == nil {
			return filepath.Join(cd, "holonet")
		}
	}
	return ".holonet"
}

// Store persists settings and profiles as JSON files.
type Store struct{ dir string }

// NewStore creates a Store rooted at dir.
func NewStore(dir string) *Store { return &Store{dir: dir} }

// Dir returns the store directory.
func (s *Store) Dir() string { return s.dir }

// SettingsPath is the settings file path.
func (s *Store) SettingsPath() string { return filepath.Join(s.dir, "settings.json") }

// ProfilesPath is the profiles file path.
func (s *Store) ProfilesPath() string { return filepath.Join(s.dir, "profiles.json") }

func (s *Store) ensure() error {
	return os.MkdirAll(s.dir, 0o700)
}

// LoadSettings reads settings.json, falling back to defaults.
func (s *Store) LoadSettings() (Settings, error) {
	var st Settings
	b, err := os.ReadFile(s.SettingsPath())
	if errors.Is(err, os.ErrNotExist) {
		st = DefaultSettings()
		return st, nil
	}
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(b, &st); err != nil {
		return DefaultSettings(), err
	}
	Normalize(&st)
	return st, nil
}

// SaveSettings writes settings.json.
func (s *Store) SaveSettings(st Settings) error {
	Normalize(&st)
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	if err := s.ensure(); err != nil {
		return err
	}
	return os.WriteFile(s.SettingsPath(), b, 0o600)
}

// LoadProfiles reads profiles.json. A missing file yields (nil, nil).
func (s *Store) LoadProfiles() ([]Profile, error) {
	b, err := os.ReadFile(s.ProfilesPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var ps []Profile
	if err := json.Unmarshal(b, &ps); err != nil {
		return nil, err
	}
	return ps, nil
}

// SaveProfiles writes profiles.json.
func (s *Store) SaveProfiles(ps []Profile) error {
	b, err := json.MarshalIndent(ps, "", "  ")
	if err != nil {
		return err
	}
	if err := s.ensure(); err != nil {
		return err
	}
	return os.WriteFile(s.ProfilesPath(), b, 0o600)
}

// AddProfile appends p, generating an ID if missing; duplicate IDs are
// replaced.
func (s *Store) AddProfile(p Profile) error {
	if p.ID == "" {
		p.ID = NewID()
	}
	if p.Added.IsZero() {
		p.Added = time.Now().UTC()
	}
	if err := p.Validate(); err != nil {
		return err
	}
	ps, err := s.LoadProfiles()
	if err != nil {
		return err
	}
	replaced := false
	for i := range ps {
		if ps[i].ID == p.ID {
			ps[i] = p
			replaced = true
			break
		}
	}
	if !replaced {
		ps = append(ps, p)
	}
	return s.SaveProfiles(ps)
}

// RemoveProfile deletes by id; reports whether anything was removed.
func (s *Store) RemoveProfile(id string) (bool, error) {
	ps, err := s.LoadProfiles()
	if err != nil {
		return false, err
	}
	out := ps[:0]
	found := false
	for _, p := range ps {
		if p.ID == id {
			found = true
			continue
		}
		out = append(out, p)
	}
	if !found {
		return false, nil
	}
	return true, s.SaveProfiles(out)
}
