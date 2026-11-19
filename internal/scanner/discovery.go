package scanner

import (
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var ipRegex = regexp.MustCompile(`^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$`)

func DiscoverHosts(target string, profile string) ([]string, error) {
	ips, err := parseTarget(target)
	if err != nil {
		return nil, fmt.Errorf("parse target %q: %w", target, err)
	}

	timeout := 2 * time.Second
	delay := time.Duration(0)
	switch profile {
	case "quick":
		timeout = 500 * time.Millisecond
	case "stealth":
		timeout = 3 * time.Second
		delay = 200 * time.Millisecond
	}

	var live []string
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 50)

	for _, ip := range ips {
		wg.Add(1)
		go func(ip string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if delay > 0 {
				time.Sleep(delay)
			}
			if isHostAlive(ip, timeout) {
				mu.Lock()
				live = append(live, ip)
				mu.Unlock()
			}
		}(ip)
	}
	wg.Wait()

	return live, nil
}

func parseTarget(target string) ([]string, error) {
	if strings.Contains(target, "/") {
		return expandCIDR(target)
	}
	if idx := strings.LastIndex(target, "-"); idx > 0 && ipRegex.MatchString(target[:idx]) {
		return expandRange(target)
	}
	if ipRegex.MatchString(target) {
		return []string{target}, nil
	}
	addrs, err := net.LookupHost(target)
	if err != nil {
		return nil, fmt.Errorf("resolve %q: %w", target, err)
	}
	return addrs, nil
}

func expandCIDR(cidr string) ([]string, error) {
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, fmt.Errorf("invalid CIDR %q: %w", cidr, err)
	}
	var ips []string
	for ip := ipNet.IP.Mask(ipNet.Mask); ipNet.Contains(ip); incIP(ip) {
		ips = append(ips, ip.String())
	}
	if len(ips) > 2 {
		ips = ips[1 : len(ips)-1]
	}
	return ips, nil
}

func expandRange(target string) ([]string, error) {
	idx := strings.LastIndex(target, "-")
	if idx < 0 {
		return nil, fmt.Errorf("invalid range: %s", target)
	}
	base := target[:idx]
	endStr := target[idx+1:]
	lastDot := strings.LastIndex(base, ".")
	if lastDot < 0 {
		return nil, fmt.Errorf("invalid range base: %s", base)
	}
	startOct, err := strconv.Atoi(base[lastDot+1:])
	if err != nil {
		return nil, fmt.Errorf("invalid range start: %s", target)
	}
	endOct, err := strconv.Atoi(endStr)
	if err != nil {
		return nil, fmt.Errorf("invalid range end: %s", target)
	}
	if startOct > endOct || startOct < 0 || endOct > 255 {
		return nil, fmt.Errorf("invalid range: %d-%d", startOct, endOct)
	}
	prefix := base[:lastDot+1]
	var ips []string
	for i := startOct; i <= endOct; i++ {
		ips = append(ips, fmt.Sprintf("%s%d", prefix, i))
	}
	return ips, nil
}

func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}

func isHostAlive(ip string, timeout time.Duration) bool {
	if icmpPing(ip, timeout) {
		return true
	}
	return tcpProbe(ip, timeout)
}

func icmpPing(ip string, timeout time.Duration) bool {
	secs := int(timeout.Seconds())
	if secs < 1 {
		secs = 1
	}
	cmd := exec.Command("ping", "-c", "1", "-W", strconv.Itoa(secs), ip)
	cmd.Stdout = nil
	cmd.Stderr = nil
	return cmd.Run() == nil
}

func tcpProbe(ip string, timeout time.Duration) bool {
	for _, port := range []string{"80", "443"} {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(ip, port), timeout)
		if err == nil {
			conn.Close()
			return true
		}
	}
	return false
}
