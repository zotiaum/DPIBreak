//go:build windows

package windivert

import (
	"fmt"
	"syscall"
	"unsafe"
)

// WinDivert layer identifiers.
const (
	LayerNetwork         = 0
	LayerNetworkForward  = 1
	LayerNetworkLayer    = 2
	LayerTransport       = 3
	LayerTransportOverla = 4
)

// WinDivert open flags.
const (
	FlagSniff      = 0x0001
	FlagDrop       = 0x0002
	FlagRecvOnly   = 0x0004
	FlagSendOnly   = 0x0008
	FlagNoInstall  = 0x0010
	FlagFragments  = 0x0020
	FlagNetworkOnly = 0x0040
)

// Handle is a WinDivert handle.
type Handle uintptr

// addressBuffer is generously sized so the kernel can always write the
// WINDIVERT_ADDRESS structure without touching memory beyond the allocation.
type addressBuffer [128]byte

// packetInfoBuffer mirrors WINDIVERT_PACKET_INFO.
type packetInfoBuffer [64]byte

var (
	modWinDivert = syscall.NewLazyDLL("WinDivert.dll")

	procOpen   = modWinDivert.NewProc("WinDivertOpen")
	procRecv   = modWinDivert.NewProc("WinDivertRecv")
	procSend   = modWinDivert.NewProc("WinDivertSend")
	procClose  = modWinDivert.NewProc("WinDivertClose")
	procHelper = modWinDivert.NewProc("WinDivertHelperCalcChecksum")
)

// Available reports whether WinDivert.dll can be loaded on this machine.
func Available() bool {
	return modWinDivert.Load() == nil
}

// Open opens a WinDivert handle with the given filter expression.
func Open(layer int8, priority int16, flags uint64, filter string) (Handle, error) {
	if err := modWinDivert.Load(); err != nil {
		return 0, fmt.Errorf("windivert: WinDivert.dll not found: %w", err)
	}
	var handle Handle
	filterPtr, err := syscall.UTF16PtrFromString(filter)
	if err != nil {
		return 0, fmt.Errorf("windivert: bad filter: %w", err)
	}
	r, _, err := procOpen.Call(
		uintptr(unsafe.Pointer(&handle)),
		uintptr(int64(layer)),
		uintptr(int64(priority)),
		uintptr(flags),
		uintptr(unsafe.Pointer(filterPtr)),
		uintptr(len(filter)*2),
	)
	if r == 0 {
		return 0, fmt.Errorf("windivert: WinDivertOpen failed: %w", err)
	}
	return handle, nil
}

// Close releases the handle.
func (h Handle) Close() error {
	if h == 0 {
		return nil
	}
	procClose.Call(uintptr(h))
	return nil
}

// Recv receives the next packet into buf.
func (h Handle) Recv(buf []byte) (int, error) {
	var addr addressBuffer
	var recvLen uint32
	var ts uint64
	r, _, err := procRecv.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&addr)),
		uintptr(unsafe.Pointer(&recvLen)),
		uintptr(unsafe.Pointer(&ts)),
	)
	if r == 0 {
		return 0, fmt.Errorf("windivert: WinDivertRecv failed: %w", err)
	}
	return int(recvLen), nil
}

// Send injects a packet back into the stack.
func (h Handle) Send(buf []byte) error {
	var addr addressBuffer
	var sendLen uint32
	var ts uint64
	r, _, err := procSend.Call(
		uintptr(h),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
		uintptr(unsafe.Pointer(&addr)),
		uintptr(unsafe.Pointer(&sendLen)),
		uintptr(unsafe.Pointer(&ts)),
	)
	if r == 0 {
		return fmt.Errorf("windivert: WinDivertSend failed: %w", err)
	}
	return nil
}

// HelperCalcChecksum computes the TCP/UDP checksum over a pseudo header and
// the payload, using the WinDivert helper so the result matches the kernel.
func HelperCalcChecksum(pseudoHeader []byte, data []byte, seed uint64) uint32 {
	r, _, _ := procHelper.Call(
		uintptr(unsafe.Pointer(&pseudoHeader[0])),
		uintptr(len(pseudoHeader)),
		uintptr(unsafe.Pointer(&data[0])),
		uintptr(len(data)),
		uintptr(seed),
	)
	return uint32(r)
}
