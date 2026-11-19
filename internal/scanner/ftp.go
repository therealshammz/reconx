package scanner

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/therealshammz/reconx/internal/output"
)

func RunFTPEnum(scanResults []output.ScanResult, verbose bool) error {
	for i := range scanResults {
		sr := &scanResults[i]
		if !hasOpenPort(sr, 21) {
			continue
		}
		if verbose {
			fmt.Fprintf(os.Stderr, "[*] ftp: %s:21\n", sr.IP)
		}
		sr.FTP = enumerateFTP(sr.IP, verbose)
	}
	return nil
}

func enumerateFTP(ip string, verbose bool) *output.FTPResult {
	fr := &output.FTPResult{}

	conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, "21"), 10*time.Second)
	if err != nil {
		if verbose {
			fmt.Fprintf(os.Stderr, "[!] ftp connect error for %s: %v\n", ip, err)
		}
		return fr
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	rd := bufio.NewReader(conn)
	banner, err := rd.ReadString('\n')
	if err == nil {
		fr.Banner = strings.TrimSpace(banner)
	}

	fr.Anonymous = testFTPAnon(ip)
	fr.TLSEnabled = testFTPTLS(ip)

	return fr
}

func testFTPAnon(ip string) bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, "21"), 10*time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	rd := bufio.NewReader(conn)
	rd.ReadString('\n')

	fmt.Fprintf(conn, "USER anonymous\r\n")
	rd.ReadString('\n')

	fmt.Fprintf(conn, "PASS anonymous@reconx.local\r\n")
	resp, err := rd.ReadString('\n')
	return err == nil && strings.HasPrefix(resp, "230")
}

func testFTPTLS(ip string) bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, "21"), 10*time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	rd := bufio.NewReader(conn)
	rd.ReadString('\n')

	fmt.Fprintf(conn, "AUTH TLS\r\n")
	resp, err := rd.ReadString('\n')
	return err == nil && strings.HasPrefix(resp, "234")
}
