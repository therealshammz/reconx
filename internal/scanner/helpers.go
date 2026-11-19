package scanner

import "github.com/therealshammz/reconx/internal/output"

func hasOpenPort(sr *output.ScanResult, port int) bool {
	for _, p := range sr.Ports {
		if p.Port == port && p.State == "open" {
			return true
		}
	}
	return false
}
