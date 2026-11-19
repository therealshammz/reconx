package intel

import (
	"fmt"
	"os"
	"strings"

	"github.com/therealshammz/reconx/internal/output"
)

var riskyServices = map[string]bool{
	"telnet": true,
	"ftp":    true,
	"rsh":    true,
	"rlogin": true,
	"rexec":  true,
	"vnc":    true,
	"rdp":    true,
	"smb":    true,
	"snmp":   true,
	"tftp":   true,
}

var smbVulnSeverity = map[string]int{
	"CRITICAL": 5,
	"HIGH":     4,
	"MEDIUM":   3,
	"LOW":      2,
	"INFO":     1,
}

func CalculateRisk(scanResults []output.ScanResult, verbose bool) error {
	for i := range scanResults {
		host := &scanResults[i]

		hostOverall := 0
		severityCounts := make(map[string]int)
		exploitableCount := 0
		kevCount := 0

		for j := range host.Ports {
			port := &host.Ports[j]
			portRisk := evaluatePortRisk(port, host, verbose)

			if portRisk > hostOverall {
				hostOverall = portRisk
			}

			for _, cve := range port.CVEs {
				severityCounts[strings.ToLower(cve.Severity)]++
				if cve.HasExploit {
					exploitableCount++
				}
				if cve.CISAKEV {
					kevCount++
				}
			}
		}

		host.OverallRisk = riskLevel(hostOverall)
		host.RiskSummary = &output.RiskSummary{
			SeverityCounts:  severityCounts,
			ExploitableCVEs: exploitableCount,
			CISAKEVCount:    kevCount,
			Overall:         host.OverallRisk,
		}

		if verbose {
			fmt.Fprintf(os.Stderr, "[Risk] %s overall=%s (score=%d) critical=%d high=%d medium=%d low=%d kev=%d\n",
				host.IP, host.OverallRisk, hostOverall,
				severityCounts["critical"], severityCounts["high"],
				severityCounts["medium"], severityCounts["low"], kevCount)
		}
	}

	return nil
}

func evaluatePortRisk(port *output.PortResult, host *output.ScanResult, verbose bool) int {
	score := 0
	var flags []string

	highestCVESeverity := evaluateCVESeverity(port.CVEs)
	score += highestCVESeverity

	if highestCVESeverity > 0 {
		flags = append(flags, fmt.Sprintf("cve:%s", severityName(highestCVESeverity)))
	}

	for _, cve := range port.CVEs {
		if cve.CISAKEV {
			score += 3
			flags = append(flags, "cisa_kev")
			break
		}
	}

	for _, cve := range port.CVEs {
		if cve.HasExploit {
			score += 2
			flags = append(flags, "public_exploit")
			break
		}
	}

	serviceLower := strings.ToLower(port.Service)
	nameLower := strings.ToLower(port.Product)

	if riskyServices[serviceLower] || riskyServices[nameLower] {
		score += 3
		flags = append(flags, "risky_service:"+port.Service)
	}

	if serviceLower == "smb" || strings.Contains(nameLower, "smb") || strings.Contains(nameLower, "samba") {
		score += evaluateSMBRisk(host)
		flags = append(flags, "smb")
	}

	sslRisk := evaluateSSLRisk(host, port.Port)
	if sslRisk > 0 {
		score += sslRisk
		flags = append(flags, "ssl_weak")
	}

	if score > 10 {
		score = 10
	}

	port.Risk = riskLevel(score)
	port.RiskFlags = dedupFlags(flags)

	return score
}

func evaluateCVESeverity(cves []output.CVEResult) int {
	maxScore := 0
	for _, cve := range cves {
		switch strings.ToLower(cve.Severity) {
		case "critical":
			if 5 > maxScore {
				maxScore = 5
			}
		case "high":
			if 4 > maxScore {
				maxScore = 4
			}
		case "medium":
			if 3 > maxScore {
				maxScore = 3
			}
		case "low":
			if 2 > maxScore {
				maxScore = 2
			}
		}
	}
	return maxScore
}

func evaluateSMBRisk(host *output.ScanResult) int {
	if host.SMB == nil {
		return 0
	}

	score := 0
	for _, vuln := range host.SMB.Vulns {
		if s, ok := smbVulnSeverity[strings.ToUpper(vuln.Severity)]; ok && s > score {
			score = s
		}
	}
	return score
}

func evaluateSSLRisk(host *output.ScanResult, port int) int {
	for _, ssl := range host.SSL {
		if ssl.Port != port {
			continue
		}
		score := 0
		if len(ssl.WeakProtocols) > 0 {
			score += 2
		}
		if len(ssl.WeakCiphers) > 0 {
			score += 1
		}
		for _, vuln := range ssl.Vulns {
			switch strings.ToUpper(vuln.Severity) {
			case "HIGH":
				score += 2
			case "MEDIUM":
				score += 1
			}
		}
		return score
	}
	return 0
}

func riskLevel(score int) string {
	switch {
	case score >= 8:
		return "Critical"
	case score >= 6:
		return "High"
	case score >= 4:
		return "Medium"
	case score >= 2:
		return "Low"
	default:
		return "Info"
	}
}

func severityName(score int) string {
	switch {
	case score >= 5:
		return "critical"
	case score >= 4:
		return "high"
	case score >= 3:
		return "medium"
	case score >= 2:
		return "low"
	default:
		return "info"
	}
}

func dedupFlags(flags []string) []string {
	seen := make(map[string]bool)
	var result []string
	for _, f := range flags {
		if !seen[f] {
			seen[f] = true
			result = append(result, f)
		}
	}
	return result
}
