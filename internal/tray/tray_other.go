//go:build !windows

package tray

import "errors"

// MenuItem is one entry of the tray menu.
type MenuItem struct {
	Title     string
	Action    func()
	Disabled  bool
	Separator bool
}

// Tray is the system tray icon.
type Tray struct {
	Title    string
	Tooltip  string
	Icon     []byte
	OnQuit   func()
	OnToggle func()

	items []MenuItem
}

// Run is not supported outside Windows.
func (t *Tray) Run(items []MenuItem) { _ = errors.New("tray: only supported on Windows") }

// Quit is not supported outside Windows.
func Quit() { _ = errors.New("tray: only supported on Windows") }

// NewIcon is not supported outside Windows.
func NewIcon() []byte { return nil }
