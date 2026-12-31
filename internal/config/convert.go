// Package config — convert.go holds small value-conversion helpers shared
// by the importers (links/clash/v2ray/singbox/wireguard INI). Incoming
// values may come from YAML (int, bool, string) or JSON (float64), so the
// helpers accept both shapes.
package config

import (
	"fmt"
	"strconv"
	"strings"
)

// imStr coerces v to a trimmed string; empty string when not a scalar.
func imStr(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case float64:
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(t)
	}
	return ""
}

// imInt coerces v to an int (JSON numbers are float64, YAML ints are int,
// Clash often stores numbers as strings).
func imInt(v any) int {
	switch t := v.(type) {
	case int:
		return t
	case int64:
		return int(t)
	case float64:
		return int(t)
	case string:
		if n, err := strconv.Atoi(strings.TrimSpace(t)); err == nil {
			return n
		}
	}
	return 0
}

// imBool coerces v to a bool.
func imBool(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		if b, err := strconv.ParseBool(strings.TrimSpace(t)); err == nil {
			return b
		}
	case float64:
		return t != 0
	case int:
		return t != 0
	}
	return false
}

// imStrs coerces v to a string list. Accepts []any, []string and single
// scalars (split on commas).
func imStrs(v any) []string {
	switch t := v.(type) {
	case []any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			if s := imStr(e); s != "" {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return t
	case string:
		if strings.TrimSpace(t) == "" {
			return nil
		}
		parts := strings.Split(t, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if s := strings.TrimSpace(p); s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	if s := imStr(v); s != "" {
		return []string{s}
	}
	return nil
}

// imMap coerces v to map[string]any, or nil.
func imMap(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

// imErrf builds a formatted error with importer context.
func imErrf(format string, args ...any) error {
	return fmt.Errorf(format, args...)
}
