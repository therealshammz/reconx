package scanner

import (
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/therealshammz/reconx/internal/output"
)

var sslPorts = []int{443, 8443, 465, 993, 995, 636, 3389}

var weakTLS = map[uint16]string{
	tls.VersionSSL30: "SSLv3",
	tls.VersionTLS10: "TLSv1.0",
	tls.VersionTLS11: "TLSv1.1",
}

var weakCipherPatterns = []string{"NULL", "anon", "EXPORT", "EXP", "3DES", "DES", "RC4"}

func RunSSLAudit(scanResults []output.ScanResult, verbose bool) error {
	for i := range scanResults {
		sr := &scanResults[i]
		for _, port := range sslPorts {
			if !hasOpenPort(sr, port) {
				continue
			}
			if verbose {
				fmt.Fprintf(os.Stderr, "[*] ssl: %s:%d\n", sr.IP, port)
			}
			r := auditSSL(sr.IP, port)
			sr.SSL = append(sr.SSL, r)
		}
	}
	return nil
}

func auditSSL(ip string, port int) output.SSLResult {
	result := output.SSLResult{Port: port}

	for ver, name := range weakTLS {
		if testTLS(ip, port, ver) {
			result.Protocols = append(result.Protocols, name)
			result.WeakProtocols = append(result.WeakProtocols, name)
			result.Vulns = append(result.Vulns, output.SSLFind{
				Name: fmt.Sprintf("Weak protocol enabled: %s", name), Severity: "HIGH",
			})
		}
	}

	for _, ver := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		if testTLS(ip, port, ver) {
			result.Protocols = append(result.Protocols, tlsVersionLabel(ver))
		}
	}

	ci, err := getActiveCipher(ip, port)
	if err == nil {
		for _, pat := range weakCipherPatterns {
			if strings.Contains(ci, pat) {
				result.WeakCiphers = append(result.WeakCiphers, ci)
				result.Vulns = append(result.Vulns, output.SSLFind{
					Name: fmt.Sprintf("Weak cipher in use: %s", ci), Severity: "MEDIUM",
				})
				break
			}
		}
	}

	return result
}

func testTLS(ip string, port int, version uint16) bool {
	conn, err := tls.DialWithDialer(
		&net.Dialer{Timeout: 5 * time.Second},
		"tcp",
		net.JoinHostPort(ip, fmt.Sprintf("%d", port)),
		&tls.Config{InsecureSkipVerify: true, MinVersion: version, MaxVersion: version},
	)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func getActiveCipher(ip string, port int) (string, error) {
	conn, err := tls.DialWithDialer(
		&net.Dialer{Timeout: 5 * time.Second},
		"tcp",
		net.JoinHostPort(ip, fmt.Sprintf("%d", port)),
		&tls.Config{InsecureSkipVerify: true},
	)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	return tls.CipherSuiteName(conn.ConnectionState().CipherSuite), nil
}

func tlsVersionLabel(v uint16) string {
	switch v {
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS13:
		return "TLSv1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}
