// Package tlsx centralizes TLS dialing for all HoloNet transports: SNI
// masking (dial host != SNI), ALPN control, fingerprint-profile hints, and
// SPKI certificate pinning.
//
// The bundled backend uses Go's crypto/tls and produces standards-compliant
// ClientHellos. Forged per-browser fingerprints (uTLS-grade) are a tracked
// milestone — see docs/ARCHITECTURE.md §"TLS fingerprinting".
package tlsx

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// Profile selects a ClientHello fingerprint profile.
type Profile string

const (
	ProfileNone    Profile = "none"
	ProfileChrome  Profile = "chrome"
	ProfileFirefox Profile = "firefox"
	ProfileIOS     Profile = "ios"
	ProfileAndroid Profile = "android"
	ProfileRandom  Profile = "random"
)

// Config describes one TLS dial.
type Config struct {
	SNI       string // SNI/verification name (empty -> dial host)
	ALPN      []string
	Insecure  bool    // skip CA verification (self-signed / pinned setups)
	PinSHA256 string  // SPKI SHA-256, hex or base64 (optional "pin-sha256:" prefix)
	Profile   Profile // fingerprint hint (advisory in stdlib backend)
}

// DialTLS connects to addr and performs the TLS handshake.
func DialTLS(ctx context.Context, network, addr string, cfg Config) (net.Conn, error) {
	if network == "" {
		network = "tcp"
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("tlsx: bad address %q: %w", addr, err)
	}
	sni := cfg.SNI
	if sni == "" {
		sni = host
	}
	conf := &tls.Config{
		ServerName:         sni,
		NextProtos:         cfg.ALPN,
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: cfg.Insecure,
	}
	if pin := strings.TrimSpace(cfg.PinSHA256); pin != "" {
		pin = strings.TrimPrefix(pin, "pin-sha256:")
		sum, err := parsePin(pin)
		if err != nil {
			return nil, err
		}
		conf.InsecureSkipVerify = true
		conf.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			for _, der := range rawCerts {
				cert, err := x509.ParseCertificate(der)
				if err != nil {
					continue
				}
				if sha256.Sum256(cert.RawSubjectPublicKeyInfo) == sum {
					return nil
				}
			}
			return errors.New("tlsx: certificate pin mismatch")
		}
	}
	d := &net.Dialer{Timeout: 15 * time.Second}
	td := &tls.Dialer{NetDialer: d, Config: conf}
	return td.DialContext(ctx, network, addr)
}

// parsePin accepts hex or base64 (std/url, optional padding) of 32 bytes.
func parsePin(s string) ([32]byte, error) {
	var out [32]byte
	if b, err := hex.DecodeString(s); err == nil && len(b) == 32 {
		copy(out[:], b)
		return out, nil
	}
	trimmed := strings.TrimRight(s, "=")
	if b, err := base64.RawStdEncoding.DecodeString(trimmed); err == nil && len(b) == 32 {
		copy(out[:], b)
		return out, nil
	}
	if b, err := base64.RawURLEncoding.DecodeString(trimmed); err == nil && len(b) == 32 {
		copy(out[:], b)
		return out, nil
	}
	return out, fmt.Errorf("tlsx: invalid pin %q", s)
}
