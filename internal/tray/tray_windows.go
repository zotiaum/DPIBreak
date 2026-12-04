//go:build windows

package tray

import (
	"encoding/binary"

	"github.com/getlantern/systray"
)

// MenuItem is one entry of the tray menu.
type MenuItem struct {
	Title string
	// Action is invoked when the item is clicked.
	Action func()
	// Disabled items are shown but cannot be clicked.
	Disabled bool
	// Separator items are drawn as a horizontal line.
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

// Run shows the tray icon and blocks until the user quits.
func (t *Tray) Run(items []MenuItem) {
	t.items = items
	systray.Run(t.onReady, t.onExit)
}

// Quit stops the tray loop.
func Quit() { systray.Quit() }

func (t *Tray) onReady() {
	if len(t.Icon) > 0 {
		systray.SetIcon(t.Icon)
	}
	systray.SetTitle(t.Title)
	systray.SetTooltip(t.Tooltip)

	for _, item := range t.items {
		if item.Separator {
			systray.AddSeparator()
			continue
		}
		title := item.Title
		if item.Disabled {
			title = title + " (devre disi)"
		}
		mi := systray.AddMenuItem(title, "")
		go func() {
			for range mi.ClickedCh {
				if item.Action != nil {
					item.Action()
				}
			}
		}()
	}
}

func (t *Tray) onExit() {
	if t.OnQuit != nil {
		t.OnQuit()
	}
}

// buildIcon renders a 16x16 32 bit ICO file for the tray icon.
func buildIcon(r, g, b uint8) []byte {
	const size = 16
	pixels := make([]byte, size*size*4)

	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			dx := float64(x) - 7.5
			dy := float64(y) - 7.5
			dist := dx*dx + dy*dy
			i := (y*size + x) * 4
			switch {
			case dist < 42:
				pixels[i+0] = b
				pixels[i+1] = g
				pixels[i+2] = r
				pixels[i+3] = 0xff
			case dist < 58:
				pixels[i+0] = b / 2
				pixels[i+1] = g / 2
				pixels[i+2] = r / 2
				pixels[i+3] = 0xff
			}
		}
	}
	// ICO/BMP stores rows bottom-up.
	for y := 0; y < size/2; y++ {
		top := y * size * 4
		bottom := (size - 1 - y) * size * 4
		for x := 0; x < size*4; x++ {
			pixels[top+x], pixels[bottom+x] = pixels[bottom+x], pixels[top+x]
		}
	}

	maskRowBytes := (size + 31) / 32 * 4
	mask := make([]byte, maskRowBytes*size)

	info := make([]byte, 40)
	binary.LittleEndian.PutUint32(info[0:], 40)
	binary.LittleEndian.PutUint32(info[4:], uint32(size))
	binary.LittleEndian.PutUint32(info[8:], uint32(size*2))
	binary.LittleEndian.PutUint16(info[12:], 1)
	binary.LittleEndian.PutUint16(info[14:], 32)
	binary.LittleEndian.PutUint32(info[20:], uint32(len(pixels)+len(mask)))

	image := append(append([]byte{}, info...), pixels...)
	image = append(image, mask...)

	header := make([]byte, 6)
	binary.LittleEndian.PutUint16(header[0:], 0)
	binary.LittleEndian.PutUint16(header[2:], 1)
	binary.LittleEndian.PutUint16(header[4:], 1)

	entry := make([]byte, 16)
	entry[0] = size
	entry[1] = size
	binary.LittleEndian.PutUint16(entry[4:], 1)
	binary.LittleEndian.PutUint16(entry[6:], 32)
	binary.LittleEndian.PutUint32(entry[8:], uint32(len(image)))
	binary.LittleEndian.PutUint16(entry[12:], 6+16)

	out := append(append([]byte{}, header...), entry...)
	out = append(out, image...)
	return out
}

// NewIcon returns the tray icon bytes.
func NewIcon() []byte {
	return buildIcon(0x2f, 0x6f, 0xed)
}
