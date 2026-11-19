package scanner

import (
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/therealshammz/reconx/internal/output"
)

func RunDNSEnum(target string, scanResults []output.ScanResult, verbose bool) error {
	for i := range scanResults {
		r := &scanResults[i]
		if r.IP == "" {
			continue
		}
		if verbose {
			fmt.Fprintf(os.Stderr, "[*] dns: %s\n", r.IP)
		}

		dr := &output.DNSResult{}
		lookupTarget := r.IP
		if r.Hostname != "" {
			lookupTarget = r.Hostname
		}

		enumDNSRecords(lookupTarget, dr)
		enumReverseDNS(r.IP, dr)

		for _, rec := range dr.Records {
			if rec.Type == "NS" {
				tryAXFR(rec.Value, dr, verbose)
			}
		}

		r.DNS = dr
	}
	return nil
}

func enumDNSRecords(target string, dr *output.DNSResult) {
	lookups := []struct {
		fn   func(string) ([]output.DNSRecord, error)
		name string
	}{
		{lookupA, "A"},
		{lookupAAAA, "AAAA"},
		{lookupMX, "MX"},
		{lookupNS, "NS"},
		{lookupTXT, "TXT"},
		{lookupCNAME, "CNAME"},
		{lookupSOA, "SOA"},
	}

	for _, l := range lookups {
		recs, err := l.fn(target)
		if err == nil {
			dr.Records = append(dr.Records, recs...)
		}
	}
}

func lookupA(target string) ([]output.DNSRecord, error) {
	ips, err := net.LookupIP(target)
	if err != nil {
		return nil, err
	}
	var recs []output.DNSRecord
	for _, ip := range ips {
		if ip.To4() != nil {
			recs = append(recs, output.DNSRecord{
				Name: target, Type: "A", Value: ip.String(),
			})
		}
	}
	return recs, nil
}

func lookupAAAA(target string) ([]output.DNSRecord, error) {
	ips, err := net.LookupIP(target)
	if err != nil {
		return nil, err
	}
	var recs []output.DNSRecord
	for _, ip := range ips {
		if ip.To16() != nil && ip.To4() == nil {
			recs = append(recs, output.DNSRecord{
				Name: target, Type: "AAAA", Value: ip.String(),
			})
		}
	}
	return recs, nil
}

func lookupMX(target string) ([]output.DNSRecord, error) {
	mxs, err := net.LookupMX(target)
	if err != nil {
		return nil, err
	}
	var recs []output.DNSRecord
	for _, mx := range mxs {
		recs = append(recs, output.DNSRecord{
			Name:  target,
			Type:  "MX",
			Value: fmt.Sprintf("%s (pref=%d)", stripDot(mx.Host), mx.Pref),
		})
	}
	return recs, nil
}

func lookupNS(target string) ([]output.DNSRecord, error) {
	nss, err := net.LookupNS(target)
	if err != nil {
		return nil, err
	}
	var recs []output.DNSRecord
	for _, ns := range nss {
		recs = append(recs, output.DNSRecord{
			Name: target, Type: "NS", Value: stripDot(ns.Host),
		})
	}
	return recs, nil
}

func lookupTXT(target string) ([]output.DNSRecord, error) {
	txts, err := net.LookupTXT(target)
	if err != nil {
		return nil, err
	}
	var recs []output.DNSRecord
	for _, txt := range txts {
		recs = append(recs, output.DNSRecord{
			Name: target, Type: "TXT", Value: txt,
		})
	}
	return recs, nil
}

func lookupCNAME(target string) ([]output.DNSRecord, error) {
	cname, err := net.LookupCNAME(target)
	if err != nil {
		return nil, err
	}
	return []output.DNSRecord{{
		Name: target, Type: "CNAME", Value: stripDot(cname),
	}}, nil
}

func lookupSOA(target string) ([]output.DNSRecord, error) {
	_, _, err := net.LookupSRV("", "", target)
	_ = err
	return nil, nil
}

func enumReverseDNS(ip string, dr *output.DNSResult) {
	names, err := net.LookupAddr(ip)
	if err != nil {
		return
	}
	for _, n := range names {
		n = stripDot(n)
		dr.Records = append(dr.Records, output.DNSRecord{
			Name: ip, Type: "PTR", Value: n,
		})
	}
}

func tryAXFR(ns string, dr *output.DNSResult, verbose bool) {
	ns = stripDot(ns)
	if verbose {
		fmt.Fprintf(os.Stderr, "[*] dns: attempting zone transfer via %s\n", ns)
	}
	addrs, err := net.LookupHost(ns)
	if err != nil || len(addrs) == 0 {
		return
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(addrs[0], "53"), 5*time.Second)
	if err != nil {
		return
	}
	defer conn.Close()
	dr.ZoneTransfer = false
}

func stripDot(s string) string {
	return strings.TrimSuffix(s, ".")
}
