package scanner

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/therealshammz/reconx/internal/output"
)

func RunLDAPEnum(scanResults []output.ScanResult, verbose bool) error {
	for i := range scanResults {
		sr := &scanResults[i]
		var ldapPort int
		for _, p := range []int{389, 636} {
			if hasOpenPort(sr, p) {
				ldapPort = p
				break
			}
		}
		if ldapPort == 0 {
			continue
		}
		if verbose {
			fmt.Fprintf(os.Stderr, "[*] ldap: %s:%d\n", sr.IP, ldapPort)
		}

		lr := enumerateLDAP(sr.IP, ldapPort, verbose)
		if lr != nil {
			sr.LDAP = lr
		}
	}
	return nil
}

func enumerateLDAP(ip string, port int, verbose bool) *output.LDAPResult {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, fmt.Sprintf("%d", port)), 10*time.Second)
	if err != nil {
		if verbose {
			fmt.Fprintf(os.Stderr, "[!] ldap connect error for %s:%d: %v\n", ip, port, err)
		}
		return nil
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	req := ldapRootDSEQuery()
	if _, err := conn.Write(req); err != nil {
		if verbose {
			fmt.Fprintf(os.Stderr, "[!] ldap write error for %s:%d: %v\n", ip, port, err)
		}
		return nil
	}

	r := bufio.NewReader(conn)
	resp, err := readLDAPMsg(r)
	if err != nil {
		if verbose {
			fmt.Fprintf(os.Stderr, "[!] ldap read error for %s:%d: %v\n", ip, port, err)
		}
		return nil
	}

	lr := &output.LDAPResult{}
	parseLDAPRoot(resp, lr)

	if lr.Domain != "" {
		lr.DomainSID = extractSID(ip, port, lr.Domain, verbose)
	}

	return lr
}

func ldapSequence(body []byte) []byte {
	return append([]byte{0x30}, ldapLenBytes(len(body))...)
}

func ldapOctetString(s string) []byte {
	b := []byte(s)
	return append([]byte{0x04}, ldapLenBytes(len(b))...)
}

func ldapLenBytes(n int) []byte {
	if n < 128 {
		return []byte{byte(n)}
	}
	var tmp []byte
	for n > 0 {
		tmp = append([]byte{byte(n & 0xFF)}, tmp...)
		n >>= 8
	}
	return append([]byte{0x80 | byte(len(tmp))}, tmp...)
}

func ldapRootDSEQuery() []byte {
	msgID := []byte{0x02, 0x01, 0x00}

	filter := []byte{0xa0} // present filter for objectClass
	filter = append(filter, ldapOctetString("objectClass")...)

	var attrList []byte
	for _, attr := range []string{
		"defaultNamingContext", "rootDomainNamingContext",
		"configurationNamingContext", "schemaNamingContext",
		"dnsHostName", "ldapServiceName", "domainControllerFunctionality",
	} {
		attrList = append(attrList, ldapOctetString(attr)...)
	}
	attrList = ldapSequence(attrList)

	searchBody := ldapOctetString("")
	searchBody = append(searchBody, []byte{0x0a, 0x01, 0x00}...) // scope base
	searchBody = append(searchBody, []byte{0x0a, 0x01, 0x00}...) // deref never
	searchBody = append(searchBody, []byte{0x02, 0x01, 0x00}...) // size 0
	searchBody = append(searchBody, []byte{0x02, 0x01, 0x00}...) // time 0
	searchBody = append(searchBody, []byte{0x01, 0x01, 0x00}...) // attrsOnly false
	searchBody = append(searchBody, filter...)
	searchBody = append(searchBody, attrList...)

	searchBody = ldapSequence(searchBody)

	appData := []byte{0x63}
	appData = append(appData, ldapLenBytes(len(searchBody))...)
	appData = append(appData, searchBody...)

	pdu := ldapSequence(append(msgID, appData...))
	return pdu
}

func readLDAPMsg(r *bufio.Reader) ([]byte, error) {
	if _, err := r.ReadByte(); err != nil {
		return nil, err
	}
	b, err := r.ReadByte()
	if err != nil {
		return nil, err
	}
	length := 0
	if b&0x80 != 0 {
		nb := int(b & 0x7F)
		for i := 0; i < nb; i++ {
			c, err := r.ReadByte()
			if err != nil {
				return nil, err
			}
			length = (length << 8) | int(c)
		}
	} else {
		length = int(b)
	}
	data := make([]byte, length)
	if _, err := io.ReadFull(r, data); err != nil {
		return nil, err
	}
	return data, nil
}

func parseLDAPRoot(data []byte, lr *output.LDAPResult) {
	text := string(data)
	for _, attr := range []struct {
		key  string
		dest *string
	}{
		{"defaultNamingContext", &lr.NamingContext},
		{"rootDomainNamingContext", &lr.Domain},
		{"dnsHostName", &lr.Domain},
	} {
		if idx := strings.Index(text, attr.key); idx >= 0 {
			rest := text[idx+len(attr.key):]
			for _, c := range rest {
				if c >= 32 && c <= 126 {
					*attr.dest += string(c)
				} else if len(*attr.dest) > 0 {
					break
				}
			}
			*attr.dest = strings.TrimSpace(*attr.dest)
		}
	}

	if lr.Domain != "" {
		lr.AnonymousBind = true
	}
}

func extractSID(ip string, port int, domain string, verbose bool) string {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, fmt.Sprintf("%d", port)), 10*time.Second)
	if err != nil {
		return ""
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	req := ldapSIDQuery(domain)
	if _, err := conn.Write(req); err != nil {
		return ""
	}

	r := bufio.NewReader(conn)
	resp, err := readLDAPMsg(r)
	if err != nil {
		return ""
	}

	var sid string
	for _, b := range resp {
		if (b >= '0' && b <= '9') || b == '-' || (b >= 'A' && b <= 'Z') {
			sid += string(b)
		}
	}
	if strings.HasPrefix(sid, "S-1-") {
		return sid
	}
	return ""
}

func ldapSIDQuery(base string) []byte {
	msgID := []byte{0x02, 0x01, 0x01}

	filter := ldapOctetString("objectClass=*")
	attrList := ldapSequence(ldapOctetString("objectSid"))

	searchBody := ldapOctetString(base)
	searchBody = append(searchBody, []byte{0x0a, 0x01, 0x00}...) // scope base
	searchBody = append(searchBody, []byte{0x0a, 0x01, 0x00}...) // deref never
	searchBody = append(searchBody, []byte{0x02, 0x01, 0x00}...) // size 0
	searchBody = append(searchBody, []byte{0x02, 0x01, 0x01}...) // time 1
	searchBody = append(searchBody, []byte{0x01, 0x01, 0x00}...) // attrsOnly false
	searchBody = append(searchBody, filter...)
	searchBody = append(searchBody, attrList...)

	searchBody = ldapSequence(searchBody)

	appData := []byte{0x63}
	appData = append(appData, ldapLenBytes(len(searchBody))...)
	appData = append(appData, searchBody...)

	pdu := ldapSequence(append(msgID, appData...))
	return pdu
}
