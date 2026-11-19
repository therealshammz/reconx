package scanner

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"os"
	"os/exec"

	"github.com/therealshammz/reconx/internal/config"
	"github.com/therealshammz/reconx/internal/output"
)

func RunPortscan(hosts []string, portArgs []string, profile string, verbose bool) ([]output.ScanResult, error) {
	if _, err := exec.LookPath("nmap"); err != nil {
		return nil, fmt.Errorf("nmap not found in PATH: install nmap to enable port scanning")
	}

	profileArgs := config.ProfileArgs(profile)

	// Check if doing full port scan — increase timeout
	isFullScan := false
	for _, arg := range portArgs {
		if arg == "-p-" {
			isFullScan = true
			break
		}
	}
	if isFullScan {
		// Replace short host-timeout with longer one for full scans
		var adjusted []string
		for i := 0; i < len(profileArgs); i++ {
			if profileArgs[i] == "--host-timeout" && i+1 < len(profileArgs) {
				adjusted = append(adjusted, "--host-timeout", "600s")
				i++ // skip old value
			} else {
				adjusted = append(adjusted, profileArgs[i])
			}
		}
		profileArgs = adjusted
	}

	var results []output.ScanResult

	// Check if running as root — fall back to TCP connect scan if not
	isRoot := os.Geteuid() == 0
	scanType := "-sS" // SYN scan (requires root)
	if !isRoot {
		scanType = "-sT" // TCP connect scan (no root needed)
		if verbose {
			fmt.Fprintf(os.Stderr, "[*] Not running as root — using TCP connect scan (-sT)\n")
		}
	}

	for _, host := range hosts {
		if verbose {
			fmt.Fprintf(os.Stderr, "[*] portscan: %s\n", host)
		}
		args := []string{scanType, "-sV", "-sC", "-oX", "-"}
		if isRoot {
			args = append(args, "-O") // OS detection only with root
		}
		args = append(args, profileArgs...)
		args = append(args, portArgs...)
		args = append(args, host)

		if verbose {
			fmt.Fprintf(os.Stderr, "[*] nmap %s\n", joinArgs(args))
		}

		cmd := exec.Command("nmap", args...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] nmap error for %s: %v\n", host, err)
			if verbose {
				fmt.Fprintf(os.Stderr, "[!] nmap output: %s\n", string(out[:min(len(out), 500)]))
			}
			continue
		}

		nr, err := parseNmapXML(out)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] xml parse error for %s: %v\n", host, err)
			if verbose {
				fmt.Fprintf(os.Stderr, "[!] raw output (first 500 bytes): %s\n", string(out[:min(len(out), 500)]))
			}
			continue
		}
		if nr != nil {
			results = append(results, *nr)
		}
	}
	return results, nil
}

func joinArgs(args []string) string {
	s := ""
	for i, a := range args {
		if i > 0 {
			s += " "
		}
		s += a
	}
	return s
}

type nmaprun struct {
	XMLName xml.Name `xml:"nmaprun"`
	Host    nmapHost `xml:"host"`
}

type nmapHost struct {
	Status    status    `xml:"status"`
	Addresses []addr    `xml:"address"`
	Hostnames hostnames `xml:"hostnames"`
	Ports     ports     `xml:"ports"`
	OS        osInfo    `xml:"os"`
}

type status struct {
	State string `xml:"state,attr"`
}

type addr struct {
	Addr     string `xml:"addr,attr"`
	AddrType string `xml:"addrtype,attr"`
	Vendor   string `xml:"vendor,attr,omitempty"`
}

type hostnames struct {
	Hostname []hostname `xml:"hostname"`
}

type hostname struct {
	Name string `xml:"name,attr"`
	Type string `xml:"type,attr"`
}

type ports struct {
	Port []port `xml:"port"`
}

type port struct {
	Protocol string  `xml:"protocol,attr"`
	PortID   int     `xml:"portid,attr"`
	State    pState  `xml:"state"`
	Service  service `xml:"service"`
}

type pState struct {
	State string `xml:"state,attr"`
}

type service struct {
	Name    string   `xml:"name,attr"`
	Product string   `xml:"product,attr,omitempty"`
	Version string   `xml:"version,attr,omitempty"`
	OSType  string   `xml:"ostype,attr,omitempty"`
	CPE     []string `xml:"cpe"`
}

type osInfo struct {
	OSMatches []osMatch `xml:"osmatch"`
}

type osMatch struct {
	Name     string    `xml:"name,attr"`
	Accuracy string    `xml:"accuracy,attr,omitempty"`
	OSClass  []osClass `xml:"osclass"`
}

type osClass struct {
	Vendor   string `xml:"vendor,attr"`
	OSFamily string `xml:"osfamily,attr,omitempty"`
	Type     string `xml:"type,attr"`
}

func parseNmapXML(data []byte) (*output.ScanResult, error) {
	// Find the start of XML (skip any nmap text output before XML)
	xmlStart := bytes.Index(data, []byte("<?xml"))
	if xmlStart < 0 {
		xmlStart = bytes.Index(data, []byte("<nmaprun"))
	}
	if xmlStart < 0 {
		return nil, fmt.Errorf("no XML found in nmap output")
	}
	data = data[xmlStart:]

	var nr nmaprun
	if err := xml.Unmarshal(data, &nr); err != nil {
		return nil, err
	}
	h := nr.Host
	if h.Status.State != "up" {
		return nil, nil
	}

	sr := &output.ScanResult{OverallRisk: "info"}

	for _, a := range h.Addresses {
		switch a.AddrType {
		case "ipv4", "ipv6":
			sr.IP = a.Addr
		case "mac":
			sr.MAC = a.Addr
			sr.Vendor = a.Vendor
		}
	}

	for _, hn := range h.Hostnames.Hostname {
		if hn.Type == "PTR" || hn.Type == "user" {
			sr.Hostname = hn.Name
			break
		}
	}

	for _, m := range h.OS.OSMatches {
		om := output.OSMatch{Name: m.Name, Accuracy: m.Accuracy}
		for _, c := range m.OSClass {
			om.Family = c.OSFamily
			break
		}
		sr.OS = append(sr.OS, om)
	}

	for _, p := range h.Ports.Port {
		if p.State.State != "open" {
			continue
		}
		pr := output.PortResult{
			Port:     p.PortID,
			Protocol: p.Protocol,
			Service:  p.Service.Name,
			Product:  p.Service.Product,
			Version:  serviceVersion(p.Service),
			State:    "open",
			Risk:     "info",
		}
		if len(p.Service.CPE) > 0 {
			pr.CPE = p.Service.CPE[0]
		}
		sr.Ports = append(sr.Ports, pr)
	}

	return sr, nil
}

func serviceVersion(s service) string {
	if s.Version != "" {
		return s.Version
	}
	return s.OSType
}
