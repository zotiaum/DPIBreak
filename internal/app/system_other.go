//go:build !windows

package app

import (
	"errors"

	"dpibreak/internal/doh"
)

// systemEngine is a placeholder on platforms without WinDivert.
type systemEngine struct{}

// newSystemEngine reports that the system wide engine is unavailable.
func newSystemEngine(cfg Config, resolver *doh.Resolver) (SystemEngine, error) {
	return nil, errors.New("sistem geneli yakalama yalnizca Windows üzerinde desteklenir")
}

func (s *systemEngine) Start() error { return errors.New("desteklenmiyor") }
func (s *systemEngine) Stop() error  { return errors.New("desteklenmiyor") }
