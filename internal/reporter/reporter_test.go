package reporter

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/therealshammz/reconx/internal/output"
)

func TestExportJSON(t *testing.T) {
	tmpDir := t.TempDir()
	results := []output.ScanResult{
		{
			IP: "192.168.1.1",
			Ports: []output.PortResult{
				{Port: 80, Service: "http", Risk: "Info"},
				{Port: 443, Service: "https", Risk: "Low"},
			},
		},
	}
	meta := output.ScanMeta{
		Target:         "192.168.1.0/24",
		Profile:        "full",
		ElapsedSeconds: 1.5,
		ToolVersion:    "2.0.0",
		GeneratedAt:    time.Now(),
	}

	err := ExportJSON(results, meta, tmpDir)
	if err != nil {
		t.Fatalf("ExportJSON failed: %v", err)
	}

	data, err := os.ReadFile(filepath.Join(tmpDir, "report.json"))
	if err != nil {
		t.Fatalf("failed to read report: %v", err)
	}

	var report output.FullReport
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatalf("failed to unmarshal report: %v", err)
	}

	if report.Meta.Target != "192.168.1.0/24" {
		t.Errorf("expected target 192.168.1.0/24, got %s", report.Meta.Target)
	}
	if len(report.Hosts) != 1 {
		t.Errorf("expected 1 host, got %d", len(report.Hosts))
	}
	if len(report.Hosts[0].Ports) != 2 {
		t.Errorf("expected 2 ports, got %d", len(report.Hosts[0].Ports))
	}
}

func TestExportJSONEmpty(t *testing.T) {
	tmpDir := t.TempDir()
	err := ExportJSON(nil, output.ScanMeta{}, tmpDir)
	if err != nil {
		t.Fatalf("ExportJSON failed on empty data: %v", err)
	}

	data, err := os.ReadFile(filepath.Join(tmpDir, "report.json"))
	if err != nil {
		t.Fatalf("failed to read report: %v", err)
	}

	var report output.FullReport
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatalf("failed to unmarshal report: %v", err)
	}
	if len(report.Hosts) != 0 {
		t.Errorf("expected 0 hosts, got %d", len(report.Hosts))
	}
}

func TestExportCSV(t *testing.T) {
	tmpDir := t.TempDir()
	results := []output.ScanResult{
		{
			IP: "10.0.0.1",
			Ports: []output.PortResult{
				{
					Port:    22,
					Service: "ssh",
					CVEs: []output.CVEResult{
						{
							ID:         "CVE-2021-99999",
							CVSSScore:  9.8,
							Severity:   "critical",
							VulnType:   "RCE",
							HasExploit: true,
							CISAKEV:    true,
							EPSSScore:  0.95,
						},
					},
				},
			},
		},
	}

	err := ExportCSV(results, tmpDir)
	if err != nil {
		t.Fatalf("ExportCSV failed: %v", err)
	}

	data, err := os.ReadFile(filepath.Join(tmpDir, "report.csv"))
	if err != nil {
		t.Fatalf("failed to read csv: %v", err)
	}

	content := string(data)
	if len(content) == 0 {
		t.Fatal("csv is empty")
	}
	// Check header
	if !contains(content, "Host") || !contains(content, "CVE_ID") {
		t.Error("csv missing expected headers")
	}
}

func TestExportCSVNoCVEs(t *testing.T) {
	tmpDir := t.TempDir()
	results := []output.ScanResult{
		{
			IP: "10.0.0.2",
			Ports: []output.PortResult{
				{Port: 80, Service: "http", Risk: "Info"},
			},
		},
	}

	err := ExportCSV(results, tmpDir)
	if err != nil {
		t.Fatalf("ExportCSV failed: %v", err)
	}

	data, err := os.ReadFile(filepath.Join(tmpDir, "report.csv"))
	if err != nil {
		t.Fatalf("failed to read csv: %v", err)
	}

	content := string(data)
	if !contains(content, "10.0.0.2") {
		t.Error("csv missing host IP")
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(s) > 0 && containsSubstr(s, sub))
}

func containsSubstr(s, sub string) bool {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// ------------------------------------------------------------- PDF tests ---

type pdfStructure struct {
	pageCount  int
	entryCount int // xref entries, including the free-list head
	sizeEntry  int // /Size from the trailer dict
}

// validatePDFStructure performs pure-Go structural checks on a generated
// PDF: header/footer, startxref -> xref keyword, and every xref entry
// pointing at its "<n> 0 obj" line. It returns the parsed page count.
func validatePDFStructure(t *testing.T, data []byte) pdfStructure {
	t.Helper()
	doc := string(data)

	if !strings.HasPrefix(doc, "%PDF-1.4\n") {
		t.Errorf("PDF does not start with %%PDF-1.4 header, got %q", firstN(doc, 20))
	}
	if !strings.HasSuffix(doc, "%%EOF\n") {
		t.Errorf("PDF does not end with %%EOF + newline, got %q", lastN(doc, 20))
	}

	// startxref must point at the literal xref keyword.
	sxIdx := strings.LastIndex(doc, "startxref\n")
	if sxIdx < 0 {
		t.Fatal("no startxref keyword found")
	}
	after := doc[sxIdx+len("startxref\n"):]
	nl := strings.IndexByte(after, '\n')
	if nl < 0 {
		t.Fatal("startxref value is not newline-terminated")
	}
	xrefOff, err := strconv.Atoi(strings.TrimSpace(after[:nl]))
	if err != nil {
		t.Fatalf("startxref value %q is not an integer: %v", after[:nl], err)
	}
	if xrefOff <= 0 || xrefOff >= len(doc) {
		t.Fatalf("startxref offset %d out of bounds (doc length %d)", xrefOff, len(doc))
	}
	if !strings.HasPrefix(doc[xrefOff:], "xref") {
		t.Errorf("startxref offset %d does not point at the xref keyword (found %q)",
			xrefOff, firstN(doc[xrefOff:], 10))
	}

	// Parse the xref table and verify every entry.
	lines := strings.Split(doc[xrefOff:], "\n")
	if lines[0] != "xref" {
		t.Fatal("xref table does not start with an 'xref' line")
	}
	hdr := strings.Fields(lines[1])
	if len(hdr) != 2 || hdr[0] != "0" {
		t.Fatalf("unexpected xref subsection header %q", lines[1])
	}
	count, err := strconv.Atoi(hdr[1])
	if err != nil {
		t.Fatalf("xref subsection count %q is not an integer: %v", hdr[1], err)
	}
	if 2+count > len(lines) {
		t.Fatalf("xref table truncated: need %d entries, only %d lines", count, len(lines)-2)
	}
	for i := 0; i < count; i++ {
		entry := lines[2+i]
		if len(entry) != 19 { // 20 bytes including the consumed '\n'
			t.Errorf("xref entry %d is not 20 bytes (got %d bytes: %q)", i, len(entry)+1, entry)
			continue
		}
		if i == 0 {
			if entry != "0000000000 65535 f " {
				t.Errorf("xref entry 0 is not the free-list head: %q", entry)
			}
			continue
		}
		if entry[11:16] != "00000" || entry[17] != 'n' {
			t.Errorf("xref entry %d has unexpected generation/type fields: %q", i, entry)
			continue
		}
		objOff, err := strconv.Atoi(entry[:10])
		if err != nil {
			t.Errorf("xref entry %d offset %q is not an integer: %v", i, entry[:10], err)
			continue
		}
		if objOff <= 0 || objOff >= len(doc) {
			t.Errorf("xref entry %d offset %d out of bounds (doc length %d)", i, objOff, len(doc))
			continue
		}
		want := fmt.Sprintf("%d 0 obj", i)
		if !strings.HasPrefix(doc[objOff:], want) {
			t.Errorf("xref entry %d offset %d does not point at %q (found %q)",
				i, objOff, want, firstN(doc[objOff:], 16))
		}
	}

	// Trailer dict: /Size must match the xref entry count, /Root must point
	// at the catalog.
	sizeMatch := regexp.MustCompile(`/Size (\d+)`).FindStringSubmatch(doc)
	if sizeMatch == nil {
		t.Fatal("no /Size in trailer")
	}
	sizeEntry, _ := strconv.Atoi(sizeMatch[1])
	if sizeEntry != count {
		t.Errorf("trailer /Size %d != xref entry count %d", sizeEntry, count)
	}
	if !strings.Contains(doc, "/Root 1 0 R") {
		t.Error("trailer does not reference the catalog via /Root 1 0 R")
	}

	// Page objects and the Pages tree /Count must agree.
	pageCount := strings.Count(doc, "/Type /Page /Parent")
	if pageCount == 0 {
		t.Error("no page objects found")
	}
	countMatch := regexp.MustCompile(`/Count (\d+)`).FindStringSubmatch(doc)
	if countMatch != nil {
		declared, _ := strconv.Atoi(countMatch[1])
		if declared != pageCount {
			t.Errorf("Pages /Count %d != number of page objects %d", declared, pageCount)
		}
	}

	// Every text operator must be balanced (sanitization guarantees no raw
	// newlines inside strings, so "ET\n" only ever terminates an operator).
	bt := strings.Count(doc, "BT /F1") + strings.Count(doc, "BT /F2")
	if et := strings.Count(doc, "ET\n"); bt != et {
		t.Errorf("unbalanced text operators: %d BT vs %d ET", bt, et)
	}

	return pdfStructure{pageCount: pageCount, entryCount: count, sizeEntry: sizeEntry}
}

func firstN(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func lastN(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}

func TestExportPDFStructure(t *testing.T) {
	tmpDir := t.TempDir()
	results := []output.ScanResult{
		{
			IP:       "192.168.1.1",
			Hostname: "web01",
			OS:       []output.OSMatch{{Name: "Linux 5.x"}},
			Ports: []output.PortResult{
				{
					Port: 443, Protocol: "tcp", Service: "https", Product: "openresty", Version: "1.25.3", Risk: "High",
					CVEs: []output.CVEResult{
						{
							ID:          "CVE-2024-0001",
							Description: `Path traversal (odd) \ café unicode`,
							CVSSScore:   9.8,
							Severity:    "Critical",
							VulnType:    "Path Traversal",
							HasExploit:  true,
							CISAKEV:     true,
							EPSSScore:   0.94,
						},
						{
							ID:          "CVE-2024-0002",
							Description: "Plain description.",
							CVSSScore:   5.3,
							Severity:    "Medium",
							VulnType:    "Info Disclosure",
						},
					},
				},
				{Port: 22, Protocol: "tcp", Service: "ssh", Product: "OpenSSH", Version: "10.2p1", Risk: "Low"},
			},
		},
	}
	meta := output.ScanMeta{
		Target:      "192.168.1.0/24",
		Profile:     "full",
		Ports:       "top100",
		ToolVersion: "2.0.0",
		GeneratedAt: time.Date(2026, 11, 19, 12, 0, 0, 0, time.UTC),
	}

	if err := ExportPDF(results, meta, tmpDir); err != nil {
		t.Fatalf("ExportPDF failed: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(tmpDir, "report.pdf"))
	if err != nil {
		t.Fatalf("failed to read pdf: %v", err)
	}

	st := validatePDFStructure(t, data)
	if st.pageCount < 1 {
		t.Errorf("expected at least 1 page, got %d", st.pageCount)
	}

	doc := string(data)
	for _, want := range []string{
		"RECONX SCAN REPORT",
		"EXECUTIVE SUMMARY",
		"HOST DETAILS",
		"CVE FINDINGS",
		"EXPLOIT INVENTORY",
		"RECOMMENDATIONS",
		"192.168.1.1",
		"CVE-2024-0001",
		"openresty",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("PDF is missing expected content %q", want)
		}
	}

	// Backslash, '(' and ')' must be escaped; the é must be sanitized away
	// rather than emitted as raw non-ASCII bytes.
	if !strings.Contains(doc, `\(odd\)`) {
		t.Error("parentheses in the description are not escaped")
	}
	if !strings.Contains(doc, `\\ caf`) {
		t.Error("backslash in the description is not escaped")
	}
	if strings.Contains(doc, "café") {
		t.Error("non-ASCII bytes leaked into the PDF stream")
	}
	if !strings.Contains(doc, "caf unicode") {
		t.Error("expected sanitized description fragment 'caf unicode'")
	}
}

func TestExportPDFMultiPage(t *testing.T) {
	tmpDir := t.TempDir()

	cves := make([]output.CVEResult, 0, 60)
	for i := 0; i < 60; i++ {
		cves = append(cves, output.CVEResult{
			ID: fmt.Sprintf("CVE-2024-%04d", 1000+i),
			Description: fmt.Sprintf(
				"Vulnerability description number %d is intentionally long so that the flowable layout wraps it across several lines and forces the CVE findings section past a single page boundary for structural validation of the xref table and object offsets.", i),
			CVSSScore:  float64(3 + i%8),
			Severity:   []string{"Critical", "High", "Medium", "Low"}[i%4],
			VulnType:   "RCE",
			HasExploit: i%3 == 0,
			CISAKEV:    i%5 == 0,
			EPSSScore:  float64(i%100) / 100.0,
		})
	}
	results := []output.ScanResult{
		{
			IP: "10.10.10.5",
			Ports: []output.PortResult{
				{
					Port: 443, Protocol: "tcp", Service: "https", Product: "nginx", Version: "1.26.0", Risk: "High",
					CVEs: cves,
				},
			},
		},
	}
	meta := output.ScanMeta{
		Target:      "10.10.10.5",
		Profile:     "quick",
		ToolVersion: "2.0.0",
		GeneratedAt: time.Now(),
	}

	if err := ExportPDF(results, meta, tmpDir); err != nil {
		t.Fatalf("ExportPDF failed: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(tmpDir, "report.pdf"))
	if err != nil {
		t.Fatalf("failed to read pdf: %v", err)
	}

	st := validatePDFStructure(t, data)
	if st.pageCount <= 1 {
		t.Errorf("expected the 60-CVE report to span more than one page, got %d", st.pageCount)
	}
}

func TestExportPDFEmpty(t *testing.T) {
	tmpDir := t.TempDir()
	meta := output.ScanMeta{
		Target:      "10.0.0.0/8",
		ToolVersion: "2.0.0",
		GeneratedAt: time.Now(),
	}

	if err := ExportPDF(nil, meta, tmpDir); err != nil {
		t.Fatalf("ExportPDF failed on empty data: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(tmpDir, "report.pdf"))
	if err != nil {
		t.Fatalf("failed to read pdf: %v", err)
	}

	st := validatePDFStructure(t, data)
	if st.pageCount < 1 {
		t.Errorf("expected at least 1 page, got %d", st.pageCount)
	}
}

func TestPDFStringSanitizeEscape(t *testing.T) {
	cases := []struct{ in, want string }{
		{`a\b(c)d`, `a\\b\(c\)d`},
		{"café", "caf"},
		{"“quoted” – dash …", `"quoted" - dash ...`},
		{"ctrl\x00\x07bytes", "ctrlbytes"},
		{"tab\tnew\nline", "tab new line"},
	}
	for _, c := range cases {
		if got := pdfString(c.in); got != c.want {
			t.Errorf("pdfString(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestPDFWrapAndTruncate(t *testing.T) {
	lines := wrapText(strings.Repeat("word ", 60), 200, 10, false)
	if len(lines) < 5 {
		t.Errorf("expected several wrapped lines, got %d", len(lines))
	}
	for i, ln := range lines {
		if w := textWidthPt(ln, 10, false); w > 200 {
			t.Errorf("wrapped line %d overflows: %.1fpt", i, w)
		}
	}

	// Unbreakable tokens wider than a line must be hard-broken.
	for i, ln := range wrapText(strings.Repeat("A", 300), 200, 10, false) {
		if w := textWidthPt(ln, 10, false); w > 200 {
			t.Errorf("hard-broken line %d overflows: %.1fpt", i, w)
		}
	}

	got := truncateToWidth(strings.Repeat("x", 200), 150, 10, false)
	if !strings.HasSuffix(got, "...") {
		t.Errorf("truncated text should end with an ellipsis, got %q", got)
	}
	if w := textWidthPt(got, 10, false); w > 150 {
		t.Errorf("truncated text overflows: %.1fpt", w)
	}
	if got := truncateToWidth("short", 150, 10, false); got != "short" {
		t.Errorf("short text should not be truncated, got %q", got)
	}
}

// pdfStreamStrings extracts every literal string shown by a Tj operator,
// in document order. The writer emits uncompressed content streams and
// escapePDFString guarantees balanced, newline-free strings, so a small
// escape-aware scanner is enough — a pure-Go pdftotext equivalent.
func pdfStreamStrings(t *testing.T, data []byte) []string {
	t.Helper()
	doc := string(data)
	var out []string
	for i := 0; i < len(doc); i++ {
		if doc[i] != '(' {
			continue
		}
		var b strings.Builder
		for j := i + 1; j < len(doc); j++ {
			if doc[j] == ')' {
				out = append(out, b.String())
				i = j
				break
			}
			if doc[j] == '\\' && j+1 < len(doc) {
				b.WriteByte(doc[j+1])
				j++
				continue
			}
			b.WriteByte(doc[j])
		}
	}
	return out
}

// TestExportPDFExecSummarySeverityCounts guards the BLOCKER where the
// exec summary and recommendations counters switched on exact uppercase
// ("CRITICAL") while the pipeline produces title case ("Critical"), so
// every real report claimed zero critical/high CVEs. The fixture uses
// only pipeline-producible severity casing.
func TestExportPDFExecSummarySeverityCounts(t *testing.T) {
	tmpDir := t.TempDir()
	results := []output.ScanResult{
		{
			IP: "192.168.1.1",
			Ports: []output.PortResult{
				{
					Port: 443, Protocol: "tcp", Service: "https", Product: "nginx", Version: "1.26.0",
					CVEs: []output.CVEResult{
						{
							ID:          "CVE-2026-0001",
							Description: "Critical RCE.",
							CVSSScore:   9.8,
							Severity:    "Critical",
							VulnType:    "RCE",
						},
						{
							ID:          "CVE-2026-0002",
							Description: "High privilege escalation.",
							CVSSScore:   7.5,
							Severity:    "High",
							VulnType:    "PrivEsc",
						},
						{
							ID:          "CVE-2026-0003",
							Description: "Low information disclosure.",
							CVSSScore:   2.1,
							Severity:    "Low",
							VulnType:    "Info Leak",
						},
					},
				},
			},
		},
	}
	meta := output.ScanMeta{
		Target:      "192.168.1.1",
		Profile:     "full",
		ToolVersion: "2.0.0",
		GeneratedAt: time.Now(),
	}

	if err := ExportPDF(results, meta, tmpDir); err != nil {
		t.Fatalf("ExportPDF failed: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(tmpDir, "report.pdf"))
	if err != nil {
		t.Fatalf("failed to read pdf: %v", err)
	}
	validatePDFStructure(t, data)

	text := pdfStreamStrings(t, data)
	next := func(label string) string {
		for i, s := range text {
			if s == label && i+1 < len(text) {
				return text[i+1]
			}
		}
		t.Fatalf("label %q not found in PDF text", label)
		return ""
	}
	if got := next("Critical CVEs:"); got != "1" {
		t.Errorf("Critical CVEs count = %q, want 1 (title-case severity must be counted)", got)
	}
	if got := next("High CVEs:"); got != "1" {
		t.Errorf("High CVEs count = %q, want 1", got)
	}
	if got := next("CVEs Identified:"); got != "3" {
		t.Errorf("CVEs Identified count = %q, want 3", got)
	}
	// The recommendations counter must agree with the exec summary.
	all := strings.Join(text, "\n")
	if !strings.Contains(all, "1 critical CVEs identified") {
		t.Errorf("recommendations must report 1 critical CVE, got text: %q", all)
	}
}
