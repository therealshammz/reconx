package scanner

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/therealshammz/reconx/internal/output"
)

var httpServicePorts = []int{80, 443, 8080, 8443, 3000, 5000, 8000, 8888, 9090}

var securityHeaders = []string{
	"Strict-Transport-Security",
	"X-Frame-Options",
	"X-Content-Type-Options",
	"Content-Security-Policy",
	"X-XSS-Protection",
}

var titlePattern = regexp.MustCompile(`(?is)<title[^>]*>(.+?)</title>`)

var techFingerprints = map[string]string{
	"nginx":      `(?i)nginx`,
	"Apache":     `(?i)apache`,
	"IIS":        `(?i)microsoft-iis`,
	"Cloudflare": `(?i)cloudflare`,
	"Akamai":     `(?i)akamai`,
	"Varnish":    `(?i)varnish`,
	"Express":    `(?i)express`,
	"PHP":        `(?i)\bphp\b`,
	"Django":     `(?i)django|wsgiserver`,
	"React":      `(?i)\breact\b`,
	"jQuery":     `(?i)jquery`,
	"Bootstrap":  `(?i)bootstrap`,
	"Tomcat":     `(?i)apache-coyote|tomcat`,
	"Jetty":      `(?i)jetty`,
	"LiteSpeed":  `(?i)litespeed`,
	"OpenResty":  `(?i)openresty`,
}

func RunHTTPProbe(scanResults []output.ScanResult, verbose bool) error {
	for i := range scanResults {
		sr := &scanResults[i]
		// Check standard HTTP ports
		for _, port := range httpServicePorts {
			if !hasOpenPort(sr, port) {
				continue
			}
			if verbose {
				fmt.Fprintf(os.Stderr, "[*] http: %s:%d\n", sr.IP, port)
			}
			result := probeHTTP(sr.IP, port)
			if result != nil {
				sr.HTTP = append(sr.HTTP, *result)
			}
		}
		// Also check any port whose service looks HTTP-like
		for _, p := range sr.Ports {
			if p.State != "open" {
				continue
			}
			isHTTP := p.Service == "http" || p.Service == "https" ||
				strings.Contains(strings.ToLower(p.Product), "http") ||
				strings.Contains(strings.ToLower(p.Product), "apache") ||
				strings.Contains(strings.ToLower(p.Product), "nginx") ||
				strings.Contains(strings.ToLower(p.Product), "iis") ||
				strings.Contains(strings.ToLower(p.Product), "glassfish") ||
				strings.Contains(strings.ToLower(p.Product), "jetty") ||
				strings.Contains(strings.ToLower(p.Product), "tomcat") ||
				strings.Contains(strings.ToLower(p.Product), "elastic")
			if !isHTTP {
				continue
			}
			// Skip if already probed
			alreadyProbed := false
			for _, h := range sr.HTTP {
				if h.Port == p.Port {
					alreadyProbed = true
					break
				}
			}
			if alreadyProbed {
				continue
			}
			if verbose {
				fmt.Fprintf(os.Stderr, "[*] http: %s:%d\n", sr.IP, p.Port)
			}
			result := probeHTTP(sr.IP, p.Port)
			if result != nil {
				sr.HTTP = append(sr.HTTP, *result)
			}
		}
	}
	return nil
}

func probeHTTP(ip string, port int) *output.HTTPResult {
	scheme := "http"
	if port == 443 || port == 8443 {
		scheme = "https"
	}

	url := fmt.Sprintf("%s://%s:%d", scheme, ip, port)
	transport := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives:   true,
		DialContext:         (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSHandshakeTimeout: 5 * time.Second,
	}
	client := &http.Client{
		Transport:     transport,
		Timeout:       10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse },
	}

	resp, err := client.Get(url)
	if err != nil {
		if scheme == "https" {
			return probeHTTPFallback(ip, port)
		}
		return nil
	}
	defer resp.Body.Close()

	result := &output.HTTPResult{
		URL:        url,
		Port:       port,
		StatusCode: resp.StatusCode,
		Headers:    make(map[string]string),
	}

	for k, v := range resp.Header {
		result.Headers[k] = v[0]
	}
	result.Server = resp.Header.Get("Server")
	result.MissingHeaders = checkHeaders(resp.Header)

	body, _ := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	if m := titlePattern.FindStringSubmatch(string(body)); len(m) >= 2 {
		result.Title = strings.TrimSpace(m[1])
	}

	result.Technologies = detectFingerprint(resp.Header, string(body))

	if scheme == "https" || resp.TLS != nil {
		t := checkTLSInfo(ip, port)
		result.TLS = &t
	}

	return result
}

func probeHTTPFallback(ip string, port int) *output.HTTPResult {
	result := &output.HTTPResult{
		URL:     fmt.Sprintf("https://%s:%d", ip, port),
		Port:    port,
		Headers: make(map[string]string),
	}
	t := checkTLSInfo(ip, port)
	result.TLS = &t
	return result
}

func checkHeaders(h http.Header) []string {
	var missing []string
	for _, name := range securityHeaders {
		if h.Get(name) == "" {
			missing = append(missing, name)
		}
	}
	return missing
}

func detectFingerprint(headers http.Header, body string) []string {
	var all string
	for k, v := range headers {
		all += k + ": " + strings.Join(v, " ") + "\n"
	}

	var techs []string
	seen := map[string]bool{}
	for name, pat := range techFingerprints {
		re := regexp.MustCompile(pat)
		if re.MatchString(all) || re.MatchString(body) {
			if !seen[name] {
				techs = append(techs, name)
				seen[name] = true
			}
		}
	}
	return techs
}

func checkTLSInfo(ip string, port int) output.TLSInfo {
	info := output.TLSInfo{}
	conn, err := tls.DialWithDialer(
		&net.Dialer{Timeout: 5 * time.Second},
		"tcp",
		net.JoinHostPort(ip, fmt.Sprintf("%d", port)),
		&tls.Config{InsecureSkipVerify: true},
	)
	if err != nil {
		return info
	}
	defer conn.Close()

	st := conn.ConnectionState()
	info.Version = tlsVersionName(st.Version)

	if st.Version < tls.VersionTLS12 {
		info.WeakProtocol = true
	}

	if len(st.PeerCertificates) > 0 {
		cert := st.PeerCertificates[0]
		info.Subject = cert.Subject.CommonName
		info.Issuer = cert.Issuer.CommonName
		info.ExpiryDate = cert.NotAfter.Format(time.RFC3339)
		if time.Now().After(cert.NotAfter) {
			info.Expired = true
		}
	}

	cs := tls.CipherSuiteName(st.CipherSuite)
	for _, weak := range []string{"RC4", "3DES", "NULL", "anon", "EXPORT", "EXP", "DES"} {
		if strings.Contains(cs, weak) {
			info.WeakCiphers = append(info.WeakCiphers, cs)
			break
		}
	}

	return info
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionSSL30:
		return "SSLv3"
	case tls.VersionTLS10:
		return "TLSv1.0"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS13:
		return "TLSv1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}
