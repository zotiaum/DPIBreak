// Package app wires the DPI bypass components together and exposes a
// single start/stop interface for the tray icon and the console.
package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"dpibreak/internal/doh"
	"dpibreak/internal/proxy"
	"dpibreak/internal/sysproxy"
)

// Mode selects how the traffic is intercepted.
type Mode string

const (
	// ModeAuto uses the WinDivert engine when it is usable and falls back
	// to the local proxy otherwise.
	ModeAuto Mode = "auto"
	// ModeProxy only runs the local HTTP/SOCKS5 proxy.
	ModeProxy Mode = "proxy"
	// ModeSystem only runs the WinDivert engine.
	ModeSystem Mode = "system"
)

// Config configures the application.
type Config struct {
	Mode Mode
	// ProxyAddress is the local address of the proxy.
	ProxyAddress string
	// DNSAddress is the local address of the DoH backed resolver.
	DNSAddress string
	// FragmentParts is the number of TLS records the ClientHello is split
	// into by the proxy.
	FragmentParts int
	// SetSystemProxy switches the Windows system proxy on while running.
	SetSystemProxy bool
	// Logger receives log lines.
	Logger func(format string, args ...any)
}

// Status describes the current state.
type Status struct {
	Running     bool
	Mode        Mode
	ProxyAddr   string
	DNSAddr     string
	SystemProxy bool
	StartedAt   time.Time
	Err         error
}

// App is the application.
type App struct {
	cfg Config

	mu       sync.Mutex
	running  bool
	system   SystemEngine
	proxySrv *proxy.Server
	dnsSrv   *doh.Server
	resolver *doh.Resolver
	prev     sysproxy.Settings
	started  time.Time
	err      error
}

// SystemEngine is the Windows specific interception engine. It is
// implemented in a platform specific file so that the rest of the
// application stays portable.
type SystemEngine interface {
	Start() error
	Stop() error
}

// New creates the application.
func New(cfg Config) *App {
	if cfg.Mode == "" {
		cfg.Mode = ModeAuto
	}
	if cfg.ProxyAddress == "" {
		cfg.ProxyAddress = "127.0.0.1:8890"
	}
	if cfg.DNSAddress == "" {
		cfg.DNSAddress = "127.0.0.1:5354"
	}
	if cfg.FragmentParts < 2 {
		cfg.FragmentParts = 2
	}
	return &App{cfg: cfg}
}

func (a *App) logf(format string, args ...any) {
	if a.cfg.Logger != nil {
		a.cfg.Logger(format, args...)
	}
}

// Start brings the interception up.
func (a *App) Start() error {
	a.mu.Lock()
	if a.running {
		a.mu.Unlock()
		return errors.New("app: already running")
	}
	a.mu.Unlock()

	resolver := doh.NewResolver()

	dnsSrv := doh.NewServer(a.cfg.DNSAddress, resolver)
	if err := dnsSrv.Start(); err != nil {
		return fmt.Errorf("app: start dns resolver: %w", err)
	}

	proxySrv := proxy.New(proxy.Config{
		Listen:        a.cfg.ProxyAddress,
		Resolver:      resolver,
		FragmentParts: a.cfg.FragmentParts,
		Logger:        a.cfg.Logger,
	})
	if err := proxySrv.Start(); err != nil {
		_ = dnsSrv.Stop()
		return fmt.Errorf("app: start proxy: %w", err)
	}

	var system SystemEngine
	usedMode := ModeProxy
	if a.cfg.Mode != ModeProxy {
		eng, err := newSystemEngine(a.cfg, resolver)
		if err != nil {
			a.logf("app: sistem motoru kullanilamiyor, proxy moduna geciliyor: %v", err)
		} else if err := eng.Start(); err != nil {
			a.logf("app: sistem motoru baslatilamadi, proxy moduna geciliyor: %v", err)
		} else {
			system = eng
			usedMode = ModeSystem
		}
	}

	var prev sysproxy.Settings
	if a.cfg.SetSystemProxy {
		prev, _ = sysproxy.Current()
		if err := sysproxy.Enable(a.cfg.ProxyAddress); err != nil {
			a.logf("app: sistem proxy acilamadi: %v", err)
		}
	}

	a.mu.Lock()
	a.running = true
	a.system = system
	a.proxySrv = proxySrv
	a.dnsSrv = dnsSrv
	a.resolver = resolver
	a.prev = prev
	a.started = time.Now()
	a.err = nil
	a.mu.Unlock()

	a.logf("app: calisiyor (mod: %s), proxy %s, DNS %s", usedMode, a.cfg.ProxyAddress, a.cfg.DNSAddress)
	return nil
}

// Stop tears everything down again.
func (a *App) Stop() error {
	a.mu.Lock()
	if !a.running {
		a.mu.Unlock()
		return nil
	}
	system := a.system
	proxySrv := a.proxySrv
	dnsSrv := a.dnsSrv
	prev := a.prev
	a.running = false
	a.system = nil
	a.proxySrv = nil
	a.dnsSrv = nil
	a.mu.Unlock()

	var firstErr error
	if system != nil {
		if err := system.Stop(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if proxySrv != nil {
		if err := proxySrv.Stop(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if dnsSrv != nil {
		if err := dnsSrv.Stop(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if a.cfg.SetSystemProxy {
		_ = sysproxy.Restore(prev)
	}
	a.logf("app: durduruldu")
	return firstErr
}

// Status returns the current state.
func (a *App) Status() Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	return Status{
		Running:   a.running,
		Mode:      a.cfg.Mode,
		ProxyAddr: a.cfg.ProxyAddress,
		DNSAddr:   a.cfg.DNSAddress,
		StartedAt: a.started,
		Err:       a.err,
	}
}

// ResolveHost resolves a name over DoH, used by the console diagnostics.
func (a *App) ResolveHost(ctx context.Context, host string) ([]net.IP, error) {
	a.mu.Lock()
	res := a.resolver
	a.mu.Unlock()
	if res == nil {
		res = doh.NewResolver()
	}
	return res.LookupIP(ctx, host)
}
