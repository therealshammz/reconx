package scanner

import (
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/therealshammz/reconx/internal/output"
)

var snmpCommunities = []string{"public", "private", "internal", "admin", "cisco", "manager"}

func RunSNMPEnum(scanResults []output.ScanResult, verbose bool) error {
	for i := range scanResults {
		sr := &scanResults[i]
		if !hasOpenPort(sr, 161) {
			continue
		}
		if verbose {
			fmt.Fprintf(os.Stderr, "[*] snmp: %s\n", sr.IP)
		}

		enumerateSNMP(sr, verbose)
	}
	return nil
}

func enumerateSNMP(sr *output.ScanResult, verbose bool) {
	for _, community := range snmpCommunities {
		if verbose {
			fmt.Fprintf(os.Stderr, "  [*] trying community: %s\n", community)
		}

		out, err := exec.Command("snmpwalk", "-v", "2c", "-c", community, sr.IP, "1.3.6.1.2.1.1.1.0").Output()
		if err != nil {
			continue
		}

		result := &output.SNMPResult{
			Community: community,
			Version:   "2c",
		}

		result.SysDescr = extractSNMPValue(string(out))

		sysOut, _ := exec.Command("snmpwalk", "-v", "2c", "-c", community, sr.IP, "1.3.6.1.2.1.1.5.0").Output()
		result.SysName = extractSNMPValue(string(sysOut))

		ifaceOut, _ := exec.Command("snmpwalk", "-v", "2c", "-c", community, sr.IP, "1.3.6.1.2.1.2.2.1.2").Output()
		for _, line := range strings.Split(string(ifaceOut), "\n") {
			if val := extractSNMPValue(line); val != "" {
				result.Interfaces = append(result.Interfaces, val)
			}
		}

		sr.SNMP = result
		return
	}
}

func extractSNMPValue(line string) string {
	line = strings.TrimSpace(line)
	idx := strings.Index(line, " STRING: ")
	if idx < 0 {
		idx = strings.Index(line, " = STRING: ")
	}
	if idx < 0 {
		idx = strings.Index(line, " = ")
		if idx < 0 {
			return ""
		}
	}
	start := idx
	if start > 0 {
		for start > 0 && line[start] != ' ' {
			start--
		}
	}
	val := strings.TrimSpace(line[start:])
	if idx2 := strings.Index(val, ": "); idx2 >= 0 {
		val = strings.TrimSpace(val[idx2+2:])
	}
	val = strings.Trim(val, `"`)
	return val
}
