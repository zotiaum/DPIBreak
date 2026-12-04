//go:build !windows

package sysproxy

import "errors"

// Settings holds the proxy configuration that is currently active.
type Settings struct {
	Enabled  bool
	Server   string
	Override string
}

// Current is not supported outside Windows.
func Current() (Settings, error) {
	return Settings{}, errors.New("sysproxy: only supported on Windows")
}

// Enable is not supported outside Windows.
func Enable(address string) error { return errors.New("sysproxy: only supported on Windows") }

// Disable is not supported outside Windows.
func Disable() error { return errors.New("sysproxy: only supported on Windows") }

// Restore is not supported outside Windows.
func Restore(s Settings) error { return errors.New("sysproxy: only supported on Windows") }
