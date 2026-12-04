//go:build windows

package sysproxy

import (
	"fmt"
	"syscall"

	"golang.org/x/sys/windows/registry"
)

const (
	internetSettingsKey = `Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings`
	wininetOptionRefresh = 37
)

// Settings holds the proxy configuration that is currently active.
type Settings struct {
	Enabled  bool
	Server   string
	Override string
}

// Current reads the current WinINET proxy settings of the user.
func Current() (Settings, error) {
	var s Settings
	key, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.QUERY_VALUE)
	if err != nil {
		return s, fmt.Errorf("sysproxy: open key: %w", err)
	}
	defer key.Close()

	enabled, _, err := key.GetIntegerValue("ProxyEnable")
	if err == nil {
		s.Enabled = enabled != 0
	}
	if server, _, err := key.GetStringValue("ProxyServer"); err == nil {
		s.Server = server
	}
	if override, _, err := key.GetStringValue("ProxyOverride"); err == nil {
		s.Override = override
	}
	return s, nil
}

// Enable turns the system proxy on and points it at the given address.
func Enable(address string) error {
	key, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("sysproxy: open key: %w", err)
	}
	defer key.Close()

	if err := key.SetDWordValue("ProxyEnable", 1); err != nil {
		return fmt.Errorf("sysproxy: set ProxyEnable: %w", err)
	}
	if err := key.SetStringValue("ProxyServer", address); err != nil {
		return fmt.Errorf("sysproxy: set ProxyServer: %w", err)
	}
	if err := key.SetStringValue("ProxyOverride", "<local>"); err != nil {
		return fmt.Errorf("sysproxy: set ProxyOverride: %w", err)
	}
	notify()
	return nil
}

// Disable turns the system proxy off.
func Disable() error {
	key, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("sysproxy: open key: %w", err)
	}
	defer key.Close()

	if err := key.SetDWordValue("ProxyEnable", 0); err != nil {
		return fmt.Errorf("sysproxy: set ProxyEnable: %w", err)
	}
	notify()
	return nil
}

// Restore puts back a previously stored configuration.
func Restore(s Settings) error {
	key, err := registry.OpenKey(registry.CURRENT_USER, internetSettingsKey, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("sysproxy: open key: %w", err)
	}
	defer key.Close()

	enabled := uint32(0)
	if s.Enabled {
		enabled = 1
	}
	if err := key.SetDWordValue("ProxyEnable", enabled); err != nil {
		return fmt.Errorf("sysproxy: set ProxyEnable: %w", err)
	}
	if s.Server != "" {
		if err := key.SetStringValue("ProxyServer", s.Server); err != nil {
			return fmt.Errorf("sysproxy: set ProxyServer: %w", err)
		}
	}
	if s.Override != "" {
		if err := key.SetStringValue("ProxyOverride", s.Override); err != nil {
			return fmt.Errorf("sysproxy: set ProxyOverride: %w", err)
		}
	}
	notify()
	return nil
}

// notify tells WinINET that the settings changed so that running browsers
// pick them up right away.
func notify() {
	mod := syscall.NewLazyDLL("wininet.dll")
	proc := mod.NewProc("InternetSetOptionW")
	proc.Call(0, uintptr(wininetOptionRefresh), 0, 0, 0)
}
