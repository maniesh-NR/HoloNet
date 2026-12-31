// Package provider defines sources of connectable server profiles: the
// Opera/SurfEasy proxy network, VPN Gate, ProtonVPN, Cloudflare WARP,
// Mozilla VPN (Guardian), Tor, Obscura, and Lantern-ecosystem transports.
//
// Providers produce config.Profile values whose Driver/Params follow the
// canonical registry in docs/ARCHITECTURE.md §6.
package provider

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"sync"
	"time"

	"github.com/holonet/holonet/internal/config"
)

// Options carries shared resources handed to every provider.
type Options struct {
	HTTP    *http.Client      // nil = default client
	DataDir string            // cache/auth persistence directory
	Creds   map[string]string // provider-specific credentials
	Logf    func(format string, args ...any)
}

func (o *Options) logf(format string, args ...any) {
	if o.Logf != nil {
		o.Logf(format, args...)
	}
}

// HTTPClient returns the configured client or a default.
func (o *Options) HTTPClient() *http.Client {
	if o.HTTP != nil {
		return o.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second}
}

// Cred returns a credential by key.
func (o *Options) Cred(key string) string { return o.Creds[key] }

// Provider is a named source of server profiles.
type Provider interface {
	Name() string
	// RequiresAuth reports whether credentials must be present in Options.
	RequiresAuth() bool
	// Refresh (re)fetches the server list / generates profiles.
	Refresh(ctx context.Context) ([]config.Profile, error)
}

// Factory builds a provider.
type Factory func(o Options) (Provider, error)

var (
	regMu sync.Mutex
	reg   = map[string]Factory{}
)

// Register installs a provider factory under name. Call from init().
func Register(name string, f Factory) {
	regMu.Lock()
	defer regMu.Unlock()
	if _, dup := reg[name]; dup {
		panic("provider: duplicate registration for " + name)
	}
	reg[name] = f
}

// ErrUnknownProvider is returned by New for unregistered names.
var ErrUnknownProvider = fmt.Errorf("provider: unknown provider")

// New builds a provider by name.
func New(name string, o Options) (Provider, error) {
	regMu.Lock()
	f, ok := reg[name]
	regMu.Unlock()
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownProvider, name)
	}
	return f(o)
}

// Names lists registered provider names, sorted.
func Names() []string {
	regMu.Lock()
	defer regMu.Unlock()
	out := make([]string, 0, len(reg))
	for n := range reg {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
