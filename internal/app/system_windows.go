//go:build windows

package app

import (
	"fmt"
	"net"
	"strconv"

	"dpibreak/internal/doh"
	"dpibreak/internal/windivert"
)

// systemEngine adapts the WinDivert engine to the SystemEngine interface.
type systemEngine struct {
	engine *windivert.Engine
}

// newSystemEngine prepares the WinDivert based system wide interception.
func newSystemEngine(cfg Config, resolver *doh.Resolver) (SystemEngine, error) {
	if !windivert.Available() {
		return nil, fmt.Errorf("WinDivert.dll bulunamadi")
	}
	host, portStr, err := net.SplitHostPort(cfg.DNSAddress)
	if err != nil {
		return nil, fmt.Errorf("DNS adresi hatali: %w", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, fmt.Errorf("DNS portu hatali: %w", err)
	}
	ip := net.ParseIP(host).To4()
	if ip == nil {
		return nil, fmt.Errorf("DNS adresi IPv4 olmali")
	}

	engine := windivert.NewEngine()
	engine.Logger = cfg.Logger
	engine.BlockQUIC = true
	copy(engine.DNSRedirectIP[:], ip)
	engine.DNSPort = uint16(port)
	return &systemEngine{engine: engine}, nil
}

func (s *systemEngine) Start() error { return s.engine.Start() }
func (s *systemEngine) Stop() error  { return s.engine.Stop() }
