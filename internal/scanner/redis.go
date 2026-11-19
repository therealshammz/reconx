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

var dangerousCmds = []string{"CONFIG", "DEBUG", "EVAL", "SCRIPT", "MODULE", "SLAVEOF"}

func RunRedisEnum(scanResults []output.ScanResult, verbose bool) error {
	for i := range scanResults {
		sr := &scanResults[i]
		if !hasOpenPort(sr, 6379) {
			continue
		}
		if verbose {
			fmt.Fprintf(os.Stderr, "[*] redis: %s:6379\n", sr.IP)
		}
		sr.Redis = enumerateRedis(sr.IP, verbose)
	}
	return nil
}

func enumerateRedis(ip string, verbose bool) *output.RedisResult {
	rr := &output.RedisResult{}

	conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, "6379"), 10*time.Second)
	if err != nil {
		if verbose {
			fmt.Fprintf(os.Stderr, "[!] redis connect error for %s: %v\n", ip, err)
		}
		return rr
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	fmt.Fprintf(conn, "INFO\r\n")
	resp, err := readRedisBulk(conn)
	if err != nil {
		if strings.Contains(err.Error(), "NOAUTH") || strings.Contains(err.Error(), "AUTH") {
			rr.AuthRequired = true
		}
		return rr
	}

	parseRedisInfo(resp, rr)

	for _, cmd := range dangerousCmds {
		if testRedisCmd(ip, cmd) {
			rr.DangerousCmds = append(rr.DangerousCmds, cmd)
		}
	}

	return rr
}

func readRedisBulk(conn net.Conn) (string, error) {
	rd := bufio.NewReader(conn)
	line, err := rd.ReadString('\n')
	if err != nil {
		return "", err
	}
	line = strings.TrimSpace(line)
	if len(line) == 0 {
		return "", fmt.Errorf("empty response")
	}

	switch line[0] {
	case '+':
		return strings.TrimPrefix(line, "+"), nil
	case '-':
		return "", fmt.Errorf("redis error: %s", strings.TrimPrefix(line, "-"))
	case ':':
		return strings.TrimPrefix(line, ":"), nil
	case '$':
		var length int
		fmt.Sscanf(line[1:], "%d", &length)
		if length < 0 {
			return "", nil
		}
		buf := make([]byte, length+2)
		n, err := rd.Read(buf)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(buf[:n])), nil
	}
	return line, nil
}

func parseRedisInfo(info string, rr *output.RedisResult) {
	for _, line := range strings.Split(info, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		switch strings.TrimSpace(parts[0]) {
		case "redis_version":
			rr.Version = strings.TrimSpace(parts[1])
		case "os":
			rr.OS = strings.TrimSpace(parts[1])
		}
	}
}

func testRedisCmd(ip, cmd string) bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, "6379"), 10*time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))

	fmt.Fprintf(conn, "%s\r\n", cmd)
	_, err = readRedisBulk(conn)
	return err == nil
}
