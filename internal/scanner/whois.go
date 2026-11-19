package scanner

import (
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/therealshammz/reconx/internal/output"
)

func RunWHOISASN(target string, scanResults []output.ScanResult, verbose bool) error {
	for i := range scanResults {
		sr := &scanResults[i]
		if sr.IP == "" {
			continue
		}
		if verbose {
			fmt.Fprintf(os.Stderr, "[*] whois: %s\n", sr.IP)
		}

		wr := &output.WHOISResult{}
		runWHOIS(sr.IP, wr, verbose)

		if wr.ASN == "" {
			runTeamCymru(sr.IP, wr, verbose)
		} else if wr.ASNOrg == "" {
			lookupASNOrg(wr, verbose)
		}

		sr.WHOIS = wr
	}
	return nil
}

func runWHOIS(ip string, wr *output.WHOISResult, verbose bool) {
	cmd := exec.Command("whois", ip)
	out, err := cmd.Output()
	if err != nil {
		if verbose {
			fmt.Fprintf(os.Stderr, "[!] whois error for %s: %v\n", ip, err)
		}
		return
	}

	for _, line := range strings.Split(string(out), "\n") {
		lower := strings.ToLower(strings.TrimSpace(line))
		parts := strings.SplitN(line, ":", 2)
		if len(parts) < 2 {
			continue
		}
		val := strings.TrimSpace(parts[1])

		switch {
		case strings.HasPrefix(lower, "orgname:"),
			strings.HasPrefix(lower, "organisation:"),
			strings.HasPrefix(lower, "organization:"),
			strings.HasPrefix(lower, "org-name:"):
			if wr.Organization == "" {
				wr.Organization = val
			}
		case strings.HasPrefix(lower, "country:"):
			if wr.Country == "" {
				wr.Country = val
			}
		case strings.HasPrefix(lower, "netrange:"),
			strings.HasPrefix(lower, "inetnum:"),
			strings.HasPrefix(lower, "cidr:"):
			if wr.NetRange == "" {
				wr.NetRange = val
			}
		case strings.HasPrefix(lower, "origin:"),
			strings.HasPrefix(lower, "originas:"):
			if wr.ASN == "" {
				if !strings.HasPrefix(val, "AS") {
					val = "AS" + val
				}
				wr.ASN = val
			}
		case strings.HasPrefix(lower, "as-name:"):
			if wr.ASNOrg == "" {
				wr.ASNOrg = val
			}
		}
	}
}

func runTeamCymru(ip string, wr *output.WHOISResult, verbose bool) {
	cmd := exec.Command("whois", "-h", "whois.cymru.com", fmt.Sprintf("-v %s", ip))
	out, err := cmd.Output()
	if err != nil {
		if verbose {
			fmt.Fprintf(os.Stderr, "[!] cymru whois error for %s: %v\n", ip, err)
		}
		return
	}

	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "AS") == false {
			continue
		}
		fields := strings.Split(line, "|")
		if len(fields) >= 3 {
			asn := strings.TrimSpace(fields[0])
			if asn != "" && asn != "NA" {
				wr.ASN = asn
				wr.ASNOrg = strings.TrimSpace(fields[2])
			}
		}
	}
}

func lookupASNOrg(wr *output.WHOISResult, verbose bool) {
	asn := strings.TrimPrefix(wr.ASN, "AS")
	cmd := exec.Command("whois", "-h", "whois.radb.net", "AS"+asn)
	out, err := cmd.Output()
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(out), "\n") {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) >= 2 && strings.EqualFold(strings.TrimSpace(parts[0]), "as-name") {
			wr.ASNOrg = strings.TrimSpace(parts[1])
			return
		}
	}
}
