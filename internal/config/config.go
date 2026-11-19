// Package config handles ReconX configuration from file, env, and CLI.
package config

import (
	"os"
	"time"
)

// Config holds all ReconX configuration.
type Config struct {
	Target      string      `json:"target"`
	Ports       string      `json:"ports"`
	PortRange   string      `json:"port_range,omitempty"`
	Profile     string      `json:"profile"`
	Modules     []string    `json:"modules"`
	Output      []string    `json:"output"`
	OutDir      string      `json:"outdir"`
	Exploit     bool        `json:"exploit"`
	NoCVE       bool        `json:"no_cve"`
	APIKey      string      `json:"api_key,omitempty"`
	Threads     int         `json:"threads"`
	Verbose     bool        `json:"verbose"`
	NVD         NVDConfig   `json:"nvd"`
	EPSS        EPSSConfig  `json:"epss"`
	ScanProfile ScanProfile `json:"scan_profile"`
}

// NVDConfig holds NVD API configuration.
type NVDConfig struct {
	BaseURL      string        `json:"base_url"`
	RequestDelay time.Duration `json:"request_delay"`
	APIKey       string        `json:"api_key,omitempty"`
}

// EPSSConfig holds EPSS API configuration.
type EPSSConfig struct {
	BaseURL   string  `json:"base_url"`
	Threshold float64 `json:"threshold"`
}

// ScanProfile holds scan timing and behavior settings.
type ScanProfile struct {
	Timing      int    `json:"timing"`
	HostTimeout string `json:"host_timeout"`
	MaxRetries  int    `json:"max_retries"`
	MinRate     int    `json:"min_rate"`
}

// DefaultConfig returns a Config with sensible defaults.
func DefaultConfig() *Config {
	return &Config{
		Ports:   "top1000",
		Profile: "full",
		Modules: []string{"all"},
		Output:  []string{"pdf", "json"},
		OutDir:  "./output",
		Threads: 10,
		NVD: NVDConfig{
			BaseURL:      "https://services.nvd.nist.gov/rest/json/cves/2.0",
			RequestDelay: 6500 * time.Millisecond,
			APIKey:       os.Getenv("NVD_API_KEY"),
		},
		EPSS: EPSSConfig{
			BaseURL:   "https://api.first.org/data/v1/epss",
			Threshold: 0.40,
		},
		ScanProfile: ScanProfile{
			Timing:      4,
			HostTimeout: "60s",
			MaxRetries:  2,
			MinRate:     100,
		},
	}
}

// AllModules returns the list of all available recon modules.
func AllModules() []string {
	return []string{
		"dns", "http", "smb", "snmp", "ssl", "whois",
		"ldap", "rdp", "ssh", "mysql", "ftp", "redis", "mongodb",
	}
}

// ResolveModules resolves "all" or a comma-separated list to a module slice.
func ResolveModules(input string) []string {
	if input == "all" {
		return AllModules()
	}
	// Simple comma split — caller should validate
	modules := []string{}
	current := ""
	for _, ch := range input {
		if ch == ',' {
			if current != "" {
				modules = append(modules, current)
				current = ""
			}
		} else {
			current += string(ch)
		}
	}
	if current != "" {
		modules = append(modules, current)
	}
	return modules
}

// PortArgs returns the nmap port arguments as a string slice for the given port selection.
func PortArgs(ports, portRange string) []string {
	switch ports {
	case "top100":
		return []string{"--top-ports", "100"}
	case "top1000":
		return []string{"--top-ports", "1000"}
	case "full":
		return []string{"-p-"}
	case "custom":
		if portRange != "" {
			return []string{"-p", portRange}
		}
		return []string{"--top-ports", "1000"}
	default:
		return []string{"--top-ports", "1000"}
	}
}

// ProfileArgs returns nmap timing/behavior args for the given profile.
func ProfileArgs(profile string) []string {
	switch profile {
	case "quick":
		return []string{"-T4", "--host-timeout", "30s", "--max-retries", "1"}
	case "stealth":
		return []string{"-T1", "--max-retries", "1", "--min-rate", "10", "--max-rate", "50"}
	case "aggressive":
		return []string{"-T5", "--host-timeout", "30s", "--min-rate", "500"}
	default: // full
		return []string{"-T4", "--host-timeout", "300s", "--max-retries", "2"}
	}
}
