package intel

import (
	"testing"

	"github.com/therealshammz/reconx/internal/output"
)

func TestRiskLevel(t *testing.T) {
	tests := []struct {
		score    int
		expected string
	}{
		{0, "Info"},
		{1, "Info"},
		{2, "Low"},
		{3, "Low"},
		{4, "Medium"},
		{5, "Medium"},
		{6, "High"},
		{7, "High"},
		{8, "Critical"},
		{10, "Critical"},
		{15, "Critical"},
	}
	for _, tt := range tests {
		got := riskLevel(tt.score)
		if got != tt.expected {
			t.Errorf("riskLevel(%d) = %s, want %s", tt.score, got, tt.expected)
		}
	}
}

func TestSeverityName(t *testing.T) {
	tests := []struct {
		score    int
		expected string
	}{
		{0, "info"},
		{1, "info"},
		{2, "low"},
		{3, "medium"},
		{4, "high"},
		{5, "critical"},
		{6, "critical"},
	}
	for _, tt := range tests {
		got := severityName(tt.score)
		if got != tt.expected {
			t.Errorf("severityName(%d) = %s, want %s", tt.score, got, tt.expected)
		}
	}
}

func TestEvaluateCVESeverity(t *testing.T) {
	tests := []struct {
		name     string
		cves     []output.CVEResult
		expected int
	}{
		{"no CVEs", nil, 0},
		{"single low", []output.CVEResult{{Severity: "low"}}, 2},
		{"single medium", []output.CVEResult{{Severity: "medium"}}, 3},
		{"single high", []output.CVEResult{{Severity: "high"}}, 4},
		{"single critical", []output.CVEResult{{Severity: "critical"}}, 5},
		{"mixed severities", []output.CVEResult{
			{Severity: "low"},
			{Severity: "critical"},
			{Severity: "medium"},
		}, 5},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := evaluateCVESeverity(tt.cves)
			if got != tt.expected {
				t.Errorf("evaluateCVESeverity() = %d, want %d", got, tt.expected)
			}
		})
	}
}

func TestDedupFlags(t *testing.T) {
	flags := []string{"cve:high", "cisa_kev", "cve:high", "public_exploit"}
	got := dedupFlags(flags)
	if len(got) != 3 {
		t.Errorf("expected 3 deduped flags, got %d: %v", len(got), got)
	}
}

func TestDedupFlagsEmpty(t *testing.T) {
	got := dedupFlags(nil)
	if got != nil {
		t.Errorf("expected nil, got %v", got)
	}
}

func TestCalculateRiskNoPorts(t *testing.T) {
	results := []output.ScanResult{
		{IP: "192.168.1.1"},
	}
	err := CalculateRisk(results, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if results[0].OverallRisk != "Info" {
		t.Errorf("expected Info risk for empty host, got %s", results[0].OverallRisk)
	}
}

func TestCalculateRiskWithCVEs(t *testing.T) {
	results := []output.ScanResult{
		{
			IP: "10.0.0.1",
			Ports: []output.PortResult{
				{
					Port:    445,
					Service: "smb",
					CVEs: []output.CVEResult{
						{ID: "CVE-2021-1234", Severity: "critical", HasExploit: true, CISAKEV: true},
						{ID: "CVE-2021-5678", Severity: "high"},
					},
				},
			},
		},
	}
	err := CalculateRisk(results, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	host := results[0]
	if host.OverallRisk != "Critical" && host.OverallRisk != "High" {
		t.Errorf("expected Critical or High risk, got %s", host.OverallRisk)
	}
	if host.RiskSummary == nil {
		t.Fatal("expected risk summary, got nil")
	}
	if host.RiskSummary.ExploitableCVEs != 1 {
		t.Errorf("expected 1 exploitable CVE, got %d", host.RiskSummary.ExploitableCVEs)
	}
	if host.RiskSummary.CISAKEVCount != 1 {
		t.Errorf("expected 1 KEV CVE, got %d", host.RiskSummary.CISAKEVCount)
	}
}

func TestEvaluateSSLRisk(t *testing.T) {
	host := &output.ScanResult{
		SSL: []output.SSLResult{
			{
				Port:          443,
				WeakProtocols: []string{"TLSv1.0"},
				WeakCiphers:   []string{"RC4"},
				Vulns: []output.SSLFind{
					{Name: "Heartbleed", Severity: "HIGH"},
				},
			},
		},
	}
	score := evaluateSSLRisk(host, 443)
	if score < 3 {
		t.Errorf("expected score >= 3 for weak SSL, got %d", score)
	}
}

func TestEvaluateSSLRiskNoMatch(t *testing.T) {
	host := &output.ScanResult{
		SSL: []output.SSLResult{
			{Port: 443},
		},
	}
	score := evaluateSSLRisk(host, 8080)
	if score != 0 {
		t.Errorf("expected 0 for non-matching port, got %d", score)
	}
}

func TestEvaluateSMBRisk(t *testing.T) {
	host := &output.ScanResult{
		SMB: &output.SMBResult{
			Vulns: []output.SMBVuln{
				{ID: "MS17-010", Name: "EternalBlue", Severity: "CRITICAL"},
			},
		},
	}
	score := evaluateSMBRisk(host)
	if score != 5 {
		t.Errorf("expected 5 for critical SMB vuln, got %d", score)
	}
}

func TestEvaluateSMBRiskNil(t *testing.T) {
	host := &output.ScanResult{SMB: nil}
	score := evaluateSMBRisk(host)
	if score != 0 {
		t.Errorf("expected 0 for nil SMB, got %d", score)
	}
}

func TestEvaluatePortRiskRiskyService(t *testing.T) {
	results := []output.ScanResult{
		{
			IP: "10.0.0.1",
			Ports: []output.PortResult{
				{Port: 23, Service: "telnet"},
				{Port: 21, Service: "ftp"},
			},
		},
	}
	err := CalculateRisk(results, false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, port := range results[0].Ports {
		if port.Risk == "Info" {
			t.Errorf("expected non-Info risk for risky service %s, got %s", port.Service, port.Risk)
		}
	}
}
