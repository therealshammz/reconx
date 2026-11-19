package scanner

import (
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"

	"github.com/therealshammz/reconx/internal/output"
)

var smbShareRe = regexp.MustCompile(`^\s*(Disk|IPC)\|(.+?)\|(.+?)\|`)

func RunSMBEnum(scanResults []output.ScanResult, verbose bool) error {
	for i := range scanResults {
		sr := &scanResults[i]
		if !hasOpenPort(sr, 445) {
			continue
		}
		if verbose {
			fmt.Fprintf(os.Stderr, "[*] smb: %s\n", sr.IP)
		}

		smb := &output.SMBResult{}
		enumSMBShares(sr.IP, smb, verbose)
		enumSMBSigning(sr.IP, smb, verbose)
		enumMS17010(sr.IP, smb, verbose)
		sr.SMB = smb
	}
	return nil
}

func enumSMBShares(ip string, smb *output.SMBResult, verbose bool) {
	cmd := exec.Command("smbclient", "-L", "//"+ip, "-N", "-g")
	out, err := cmd.Output()
	if err != nil {
		if verbose {
			fmt.Fprintf(os.Stderr, "[!] smbclient -L for %s: %v\n", ip, err)
		}
		return
	}

	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "|", 4)
		if len(parts) < 3 {
			continue
		}
		if parts[0] != "Disk" {
			continue
		}
		share := output.SMBShare{
			Name:    parts[1],
			Comment: parts[2],
			Access:  "DENIED",
		}
		if testSMBAccess(ip, parts[1]) {
			share.Access = "READ"
		}
		smb.Shares = append(smb.Shares, share)
	}
}

func testSMBAccess(ip, share string) bool {
	cmd := exec.Command("smbclient", fmt.Sprintf("//%s/%s", ip, share), "-N", "-c", "ls")
	return cmd.Run() == nil
}

func enumSMBSigning(ip string, smb *output.SMBResult, verbose bool) {
	cmd := exec.Command("nmap", "-p", "445", "--script", "smb2-security-mode", "-oX", "-", ip)
	out, err := cmd.Output()
	if err != nil {
		if verbose {
			fmt.Fprintf(os.Stderr, "[!] smb signing check for %s: %v\n", ip, err)
		}
		smb.Signing = "unknown"
		return
	}

	text := string(out)
	if strings.Contains(text, "enabled and required") {
		smb.Signing = "required"
	} else if strings.Contains(text, "enabled but not required") {
		smb.Signing = "enabled_not_required"
	} else {
		smb.Signing = "disabled"
	}
}

func enumMS17010(ip string, smb *output.SMBResult, verbose bool) {
	cmd := exec.Command("nmap", "-p", "445", "--script", "smb-vuln-ms17-010", "-oX", "-", ip)
	out, err := cmd.Output()
	if err != nil {
		if verbose {
			fmt.Fprintf(os.Stderr, "[!] ms17-010 check for %s: %v\n", ip, err)
		}
		return
	}

	if strings.Contains(string(out), "VULNERABLE") {
		smb.Vulns = append(smb.Vulns, output.SMBVuln{
			ID:       "MS17-010",
			Name:     "EternalBlue SMBv1 Remote Code Execution",
			Severity: "CRITICAL",
		})
	}
}
