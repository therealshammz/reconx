package scanner

import (
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/therealshammz/reconx/internal/output"
)

func RunRDPEnum(scanResults []output.ScanResult, verbose bool) error {
	for i := range scanResults {
		sr := &scanResults[i]
		if !hasOpenPort(sr, 3389) {
			continue
		}
		if verbose {
			fmt.Fprintf(os.Stderr, "[*] rdp: %s:3389\n", sr.IP)
		}
		sr.RDP = enumerateRDP(sr.IP, verbose)
	}
	return nil
}

func enumerateRDP(ip string, verbose bool) *output.RDPResult {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, "3389"), 10*time.Second)
	if err != nil {
		if verbose {
			fmt.Fprintf(os.Stderr, "[!] rdp connect error for %s: %v\n", ip, err)
		}
		return nil
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	header := make([]byte, 4)
	if _, err := conn.Read(header); err != nil {
		return nil
	}
	if header[0] != 0x03 {
		return nil
	}
	tpktLen := int(header[2])<<8 | int(header[3])
	if tpktLen < 8 {
		return nil
	}

	payload := make([]byte, tpktLen-4)
	if _, err := conn.Read(payload); err != nil {
		return nil
	}

	return parseRDP(payload)
}

func parseRDP(data []byte) *output.RDPResult {
	r := &output.RDPResult{}
	if len(data) < 8 {
		return r
	}

	if data[0] == 0x02 || data[0] == 0x03 {
		for i := 4; i < len(data)-1; i++ {
			if data[i] == 0x02 && data[i+1] == 0x00 {
				r.NLAEnabled = true
				break
			}
		}
	}

	if len(data) >= 12 {
		switch data[11] & 0x03 {
		case 0:
			r.EncryptionLevel = "None"
		case 1:
			r.EncryptionLevel = "Low (40-bit)"
		case 2:
			r.EncryptionLevel = "Client Compatible (56-bit)"
		case 3:
			r.EncryptionLevel = "High (128-bit)"
		case 4:
			r.EncryptionLevel = "FIPS"
		}
	}

	if len(data) >= 8 {
		r.OSVersion = rdpOSVersion(data)
	}

	if !r.NLAEnabled {
		ver := strings.ToLower(r.OSVersion)
		if strings.Contains(ver, "windows 7") ||
			strings.Contains(ver, "2008") ||
			strings.Contains(ver, "vista") ||
			strings.Contains(ver, "xp") {
			r.BlueKeepVuln = true
		}
	}

	return r
}

func rdpOSVersion(data []byte) string {
	ver := data[11]
	switch {
	case ver == 0x02:
		return "Windows NT 4.0"
	case ver == 0x04:
		return "Windows 2000"
	case ver == 0x05:
		return "Windows XP"
	case ver == 0x06:
		return "Windows Server 2003"
	case ver == 0x07:
		return "Windows Vista / Server 2008"
	case ver == 0x08:
		return "Windows 7 / Server 2008 R2"
	case ver == 0x09:
		return "Windows 8 / Server 2012"
	case ver == 0x0a:
		return "Windows 8.1 / Server 2012 R2"
	case ver >= 0x0b:
		return "Windows 10+ / Server 2016+"
	default:
		return fmt.Sprintf("Unknown (0x%02x)", ver)
	}
}
