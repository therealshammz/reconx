package scanner

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/therealshammz/reconx/internal/output"
)

var weakKEX = []string{
	"diffie-hellman-group1-sha1",
	"diffie-hellman-group14-sha1",
	"diffie-hellman-group-exchange-sha1",
}

var weakSSHCiphers = []string{
	"aes128-cbc", "aes192-cbc", "aes256-cbc",
	"3des-cbc", "arcfour", "arcfour128", "arcfour256",
	"blowfish-cbc", "cast128-cbc", "rijndael-cbc@lysator.liu.se",
}

func RunSSHEnum(scanResults []output.ScanResult, verbose bool) error {
	for i := range scanResults {
		sr := &scanResults[i]
		if !hasOpenPort(sr, 22) {
			continue
		}
		if verbose {
			fmt.Fprintf(os.Stderr, "[*] ssh: %s:22\n", sr.IP)
		}
		sr.SSH = enumerateSSH(sr.IP, verbose)
	}
	return nil
}

func enumerateSSH(ip string, verbose bool) *output.SSHResult {
	ssh := &output.SSHResult{}

	banner := readSSHBanner(ip)
	ssh.Banner = strings.TrimSpace(banner)

	algos := readSSHKeys(ip)
	for _, a := range algos {
		for _, wk := range weakKEX {
			if strings.Contains(a, wk) {
				ssh.WeakKEX = append(ssh.WeakKEX, a)
				break
			}
		}
		for _, wc := range weakSSHCiphers {
			if strings.Contains(a, wc) {
				ssh.WeakCiphers = append(ssh.WeakCiphers, a)
				break
			}
		}
	}
	ssh.Algorithms = algos
	return ssh
}

func readSSHBanner(ip string) string {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, "22"), 10*time.Second)
	if err != nil {
		return ""
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if err != nil {
		return ""
	}
	return string(buf[:n])
}

func readSSHKeys(ip string) []string {
	var keys []string

	cmd := exec.Command("ssh-keyscan", "-t", "rsa,ecdsa,ed25519", ip)
	out, err := cmd.Output()
	if err != nil && len(out) == 0 {
		return keys
	}

	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			keys = append(keys, line)
		}
	}
	return keys
}
