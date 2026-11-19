package scanner

import (
	"fmt"
	"net"
	"os"
	"time"

	"github.com/therealshammz/reconx/internal/output"
)

func RunMySQLEnum(scanResults []output.ScanResult, verbose bool) error {
	for i := range scanResults {
		sr := &scanResults[i]
		if !hasOpenPort(sr, 3306) {
			continue
		}
		if verbose {
			fmt.Fprintf(os.Stderr, "[*] mysql: %s:3306\n", sr.IP)
		}
		sr.MySQL = enumerateMySQL(sr.IP, verbose)
	}
	return nil
}

func enumerateMySQL(ip string, verbose bool) *output.MySQLResult {
	mr := &output.MySQLResult{}

	conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, "3306"), 10*time.Second)
	if err != nil {
		if verbose {
			fmt.Fprintf(os.Stderr, "[!] mysql connect error for %s: %v\n", ip, err)
		}
		return mr
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		if verbose {
			fmt.Fprintf(os.Stderr, "[!] mysql read error for %s: %v\n", ip, err)
		}
		return mr
	}

	packet := buf[:n]
	if len(packet) < 5 {
		return mr
	}

	payloadLen := int(packet[0]) | int(packet[1])<<8 | int(packet[2])<<16
	payload := packet[4:]
	if len(payload) < payloadLen {
		return mr
	}
	payload = payload[:payloadLen]

	parseMySQLGreeting(payload, mr)

	mr.EmptyRoot = testMySQLRoot(ip, verbose)

	return mr
}

func parseMySQLGreeting(payload []byte, mr *output.MySQLResult) {
	if len(payload) < 5 {
		return
	}
	pos := 1

	end := pos
	for end < len(payload) && payload[end] != 0 {
		end++
	}
	if end >= len(payload) {
		return
	}
	mr.Version = string(payload[pos:end])

	text := string(payload)
	if idx := subIndex(text, "caching_sha2_password"); idx >= 0 {
		mr.AuthPlugin = "caching_sha2_password"
	} else if idx := subIndex(text, "mysql_native_password"); idx >= 0 {
		mr.AuthPlugin = "mysql_native_password"
	}
}

func testMySQLRoot(ip string, verbose bool) bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, "3306"), 10*time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return false
	}
	greeting := buf[4:n]

	auth := buildMySQLAuth("root", "", greeting)
	if _, err := conn.Write(auth); err != nil {
		return false
	}

	resp := make([]byte, 4096)
	n, err = conn.Read(resp)
	if err != nil {
		return false
	}
	return n > 4 && resp[4] == 0x00
}

func buildMySQLAuth(user, pass string, greeting []byte) []byte {
	body := make([]byte, 0, 128)

	body = append(body, 0xff, 0xff, 0xff, 0xff)
	body = append(body, 0x08, 0x00, 0x00, 0x00)

	body = append(body, 0x00, 0x00, 0x00, 0x00)
	body = append(body, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	body = append(body, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)

	body = append(body, []byte(user)...)
	body = append(body, 0x00)

	if pass != "" {
		body = append(body, byte(20))
	}

	packet := make([]byte, 4, 4+len(body))
	packet[0] = byte(len(body))
	packet[1] = byte(len(body) >> 8)
	packet[2] = byte(len(body) >> 16)
	packet[3] = 0x01
	packet = append(packet, body...)
	return packet
}

func subIndex(s, sub string) int {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
