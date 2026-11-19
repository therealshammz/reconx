package reporter

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/therealshammz/reconx/internal/output"
)

// Page geometry: A4 portrait (595 x 842 pt), 50 pt side margins.
// The builder lays out flowable text with a baseline cursor; once the cursor
// passes the bottom margin a new page (content stream) is started.
const (
	pageWidth    = 595.0
	pageHeight   = 842.0
	marginX      = 50.0
	marginTop    = 56.0
	marginBottom = 60.0
	contentWidth = pageWidth - 2*marginX

	bodySize       = 10.0
	bodyLeading    = 14.0
	tableSize      = 9.0
	tableLeading   = 13.0
	descSize       = 9.0
	descLeading    = 12.0
	headingSize    = 13.0
	headingLeading = 18.0
	colGap         = 6.0
	kvLabelWidth   = 150.0
)

func ExportPDF(scanResults []output.ScanResult, meta output.ScanMeta, outDir string) error {
	if err := os.MkdirAll(outDir, 0755); err != nil {
		return fmt.Errorf("create output dir: %w", err)
	}

	path := filepath.Join(outDir, "report.pdf")
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create pdf file: %w", err)
	}
	defer f.Close()

	pdf := newPDFBuilder()
	pdf.addCoverPage(meta)
	pdf.addExecutiveSummary(scanResults, meta)
	pdf.addHostDetails(scanResults)
	pdf.addCVEFindings(scanResults)
	pdf.addExploitInventory(scanResults)
	pdf.addRecommendations(scanResults)

	if err := pdf.output(f); err != nil {
		return fmt.Errorf("write pdf: %w", err)
	}

	fmt.Printf("  [pdf]  wrote %s\n", path)
	return nil
}

// pdfBuilder accumulates one content stream per page. y is the baseline of
// the next line to be drawn (PDF user space, origin bottom-left, y up).
type pdfBuilder struct {
	pages   [][]byte
	content []byte
	y       float64
	version string
}

func newPDFBuilder() *pdfBuilder {
	return &pdfBuilder{
		pages: nil,
		y:     pageHeight - marginTop,
	}
}

// ---------------------------------------------------------------- layout ---

func (p *pdfBuilder) emit(s string) {
	p.content = append(p.content, s...)
}

// newPage flushes the current content stream and resets the cursor.
func (p *pdfBuilder) newPage() {
	p.pages = append(p.pages, p.content)
	p.content = nil
	p.y = pageHeight - marginTop
}

// ensureRoomLines breaks to a new page unless n more lines of the given
// leading still fit above the bottom margin.
func (p *pdfBuilder) ensureRoomLines(n int, leading float64) {
	need := marginBottom + float64(n-1)*leading
	if p.y < need {
		p.newPage()
	}
}

// textAt writes a single sanitized/escaped string at an absolute position.
func (p *pdfBuilder) textAt(x, y float64, font string, size float64, s string) {
	p.emit(fmt.Sprintf("BT /%s %.1f Tf %.1f %.1f Td (%s) Tj ET\n", font, size, x, y, pdfString(s)))
}

// rule draws a horizontal separator line across the content width.
func (p *pdfBuilder) rule() {
	p.emit(fmt.Sprintf("q 0.6 G 0.8 w %.1f %.1f m %.1f %.1f l S Q\n",
		marginX, p.y, marginX+contentWidth, p.y))
}

func (p *pdfBuilder) bodyLine(s string) {
	for _, ln := range wrapText(s, contentWidth, bodySize, false) {
		p.ensureRoomLines(1, bodyLeading)
		p.textAt(marginX, p.y, "F1", bodySize, ln)
		p.y -= bodyLeading
	}
}

func (p *pdfBuilder) boldLine(s string) {
	for _, ln := range wrapText(s, contentWidth, bodySize, true) {
		p.ensureRoomLines(1, bodyLeading)
		p.textAt(marginX, p.y, "F2", bodySize, ln)
		p.y -= bodyLeading
	}
}

// heading renders a centered section title between two rules, mirroring the
// ==== separators of the text-only predecessor.
func (p *pdfBuilder) heading(s string) {
	p.y -= 14
	p.ensureRoomLines(3, headingLeading)
	p.rule()
	p.y -= headingLeading
	p.textAt(centeredX(s, headingSize, true), p.y, "F2", headingSize, s)
	p.y -= 5
	p.rule()
	p.y -= 12
}

// mixedLine writes boldText at the left margin and regular rest at restX on
// one baseline. Td offsets are relative to the line start, not the previous
// glyph position, so the second offset is simply restX - marginX.
func (p *pdfBuilder) mixedLine(boldText, rest string, restX float64, size float64) {
	p.ensureRoomLines(1, bodyLeading)
	boldText = truncateToWidth(boldText, restX-marginX-colGap, size, true)
	rest = truncateToWidth(rest, marginX+contentWidth-restX, size, false)
	p.emit(fmt.Sprintf("BT /F2 %.1f Tf %.1f %.1f Td (%s) Tj /F1 %.1f Tf %.1f 0 Td (%s) Tj ET\n",
		size, marginX, p.y, escapePDFString(boldText), size, restX-marginX, escapePDFString(rest)))
	p.y -= bodyLeading
}

// kvRow writes a bold label at the left margin and its value at a fixed
// column, used by the executive summary.
func (p *pdfBuilder) kvRow(label, value string) {
	p.ensureRoomLines(1, bodyLeading)
	label = truncateToWidth(label+":", kvLabelWidth-colGap, bodySize, true)
	value = truncateToWidth(value, contentWidth-kvLabelWidth, bodySize, false)
	p.emit(fmt.Sprintf("BT /F2 %.1f Tf %.1f %.1f Td (%s) Tj /F1 %.1f Tf %.1f 0 Td (%s) Tj ET\n",
		bodySize, marginX, p.y, escapePDFString(label), bodySize, kvLabelWidth, escapePDFString(value)))
	p.y -= bodyLeading
}

// tableRow renders fixed-width columns on one baseline; each cell is
// hard-truncated to its column so nothing overflows the page.
func (p *pdfBuilder) tableRow(cols []float64, cells []string, bold bool) {
	p.ensureRoomLines(1, tableLeading)
	font := "F1"
	if bold {
		font = "F2"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "BT /%s %.1f Tf", font, tableSize)
	for i, cell := range cells {
		if i >= len(cols) {
			break
		}
		txt := truncateToWidth(cell, cols[i]-colGap, tableSize, bold)
		if i == 0 {
			fmt.Fprintf(&b, " %.1f %.1f Td (%s) Tj", marginX, p.y, escapePDFString(txt))
		} else {
			fmt.Fprintf(&b, " %.1f 0 Td (%s) Tj", cols[i-1], escapePDFString(txt))
		}
	}
	b.WriteString(" ET\n")
	p.emit(b.String())
	p.y -= tableLeading
}

// --------------------------------------------------------------- sections ---

func (p *pdfBuilder) addCoverPage(meta output.ScanMeta) {
	p.version = meta.ToolVersion
	p.y -= 230
	title := "RECONX SCAN REPORT"
	p.textAt(centeredX(title, 22, true), p.y, "F2", 22, title)
	p.y -= 34
	p.rule()
	p.y -= 30
	for _, ln := range []string{
		"Target: " + meta.Target,
		"Date: " + meta.GeneratedAt.Format(time.RFC1123),
		"Version: v" + meta.ToolVersion,
	} {
		p.textAt(centeredX(ln, 11, false), p.y, "F1", 11, ln)
		p.y -= 18
	}
	p.newPage()
}

func (p *pdfBuilder) addExecutiveSummary(results []output.ScanResult, meta output.ScanMeta) {
	totalPorts := 0
	totalCVEs := 0
	critical := 0
	high := 0
	exploitable := 0
	kev := 0

	for _, host := range results {
		for _, port := range host.Ports {
			totalPorts++
			for _, cve := range port.CVEs {
				totalCVEs++
				// The pipeline emits title-case severities ("Critical",
				// "High" via convertSeverity); compare case-insensitively
				// so the counts never silently zero out.
				switch strings.ToUpper(cve.Severity) {
				case "CRITICAL":
					critical++
				case "HIGH":
					high++
				}
				if cve.HasExploit {
					exploitable++
				}
				if cve.CISAKEV {
					kev++
				}
			}
		}
	}

	p.heading("EXECUTIVE SUMMARY")
	p.kvRow("Target", meta.Target)
	p.kvRow("Profile", meta.Profile)
	p.kvRow("Port Range", meta.Ports)
	p.kvRow("Generated", meta.GeneratedAt.Format(time.RFC1123))
	p.kvRow("ReconX Version", "v"+meta.ToolVersion)
	p.y -= 6
	p.kvRow("Hosts Scanned", fmt.Sprintf("%d", len(results)))
	p.kvRow("Open Ports", fmt.Sprintf("%d", totalPorts))
	p.kvRow("CVEs Identified", fmt.Sprintf("%d", totalCVEs))
	p.kvRow("Critical CVEs", fmt.Sprintf("%d", critical))
	p.kvRow("High CVEs", fmt.Sprintf("%d", high))
	p.kvRow("Exploitable CVEs", fmt.Sprintf("%d", exploitable))
	p.kvRow("CISA KEV Listed", fmt.Sprintf("%d", kev))
	p.y -= 8
}

var hostTableCols = []float64{32, 38, 76, 120, 68, 42, 60}

func (p *pdfBuilder) addHostDetails(results []output.ScanResult) {
	p.heading("HOST DETAILS")

	for _, host := range results {
		hostname := host.Hostname
		if hostname == "" {
			hostname = "-"
		}
		osStr := "-"
		if len(host.OS) > 0 {
			osStr = host.OS[0].Name
		}

		p.mixedLine(host.IP, "Hostname: "+hostname+"    OS: "+osStr, marginX+110, bodySize)
		p.tableRow(hostTableCols,
			[]string{"Port", "Proto", "Service", "Product", "Version", "Risk", "CVEs"}, true)
		if len(host.Ports) == 0 {
			p.bodyLine("(no open ports)")
		}
		for _, port := range host.Ports {
			cveCount := fmt.Sprintf("%d", len(port.CVEs))
			if len(port.CVEs) == 0 {
				cveCount = "-"
			}
			p.tableRow(hostTableCols, []string{
				fmt.Sprintf("%d", port.Port),
				port.Protocol,
				port.Service,
				port.Product,
				port.Version,
				port.Risk,
				cveCount,
			}, false)
		}
		p.y -= 10
	}
	if len(results) == 0 {
		p.bodyLine("No hosts were scanned.")
	}
}

func (p *pdfBuilder) addCVEFindings(results []output.ScanResult) {
	p.heading("CVE FINDINGS")

	found := false
	for _, host := range results {
		for _, port := range host.Ports {
			for _, cve := range port.CVEs {
				found = true
				p.cveEntry(host.IP, port, cve)
			}
		}
	}
	if !found {
		p.bodyLine("No CVEs identified.")
	}
}

// cveEntry renders one finding as a summary line (bold CVE ID + details)
// followed by the full description wrapped across the content width.
func (p *pdfBuilder) cveEntry(hostIP string, port output.PortResult, cve output.CVEResult) {
	// The summary line below renders at body leading (mixedLine), so
	// reserve with bodyLeading too — descLeading under-reserves and can
	// orphan the summary line at the page bottom.
	p.ensureRoomLines(2, bodyLeading)
	summary := fmt.Sprintf("%s:%d  CVSS %.1f  %s  %s  Expl:%s  KEV:%s  EPSS:%s",
		hostIP, port.Port, cve.CVSSScore, cve.Severity, cve.VulnType,
		yesNo(cve.HasExploit), yesNo(cve.CISAKEV), epssLabel(cve.EPSSScore))
	p.mixedLine(cve.ID, summary, marginX+115, bodySize)

	desc := strings.TrimSpace(cve.Description)
	if desc == "" {
		desc = "-"
	}
	for _, ln := range wrapText(desc, contentWidth-14, descSize, false) {
		p.ensureRoomLines(1, descLeading)
		p.textAt(marginX+14, p.y, "F1", descSize, ln)
		p.y -= descLeading
	}
	p.y -= 5
}

var exploitTableCols = []float64{80, 34, 90, 62, 40, 34, 150}

func (p *pdfBuilder) addExploitInventory(results []output.ScanResult) {
	p.heading("EXPLOIT INVENTORY")
	p.tableRow(exploitTableCols,
		[]string{"Host", "Port", "CVE ID", "Severity", "CVSS", "KEV", "PoC Repos"}, true)

	hasExploits := false
	for _, host := range results {
		for _, port := range host.Ports {
			for _, cve := range port.CVEs {
				if !cve.HasExploit && !cve.CISAKEV {
					continue
				}
				hasExploits = true
				kevStr := "No"
				if cve.CISAKEV {
					kevStr = "Yes"
				}
				pocStr := fmt.Sprintf("%d repo(s)", len(cve.PoCRepos))
				if len(cve.PoCRepos) == 0 {
					pocStr = "-"
				}
				p.tableRow(exploitTableCols, []string{
					host.IP,
					fmt.Sprintf("%d", port.Port),
					cve.ID,
					cve.Severity,
					fmt.Sprintf("%.1f", cve.CVSSScore),
					kevStr,
					pocStr,
				}, false)
			}
		}
	}
	if !hasExploits {
		p.bodyLine("No exploitable vulnerabilities or KEV-listed CVEs found.")
	}
}

func (p *pdfBuilder) addRecommendations(results []output.ScanResult) {
	var critical, kev, exploitable int
	for _, host := range results {
		for _, port := range host.Ports {
			for _, cve := range port.CVEs {
				switch strings.ToUpper(cve.Severity) {
				case "CRITICAL":
					critical++
				}
				if cve.CISAKEV {
					kev++
				}
				if cve.HasExploit {
					exploitable++
				}
			}
		}
	}

	p.heading("RECOMMENDATIONS")
	recs := []struct{ title, body string }{
		{"1. Patch Critical Vulnerabilities",
			fmt.Sprintf("%d critical CVEs identified. Immediate remediation required.", critical)},
		{"2. Address CISA KEV Vulnerabilities",
			fmt.Sprintf("%d KEV-listed vulnerabilities. Actively exploited - emergency patching.", kev)},
		{"3. Remediate Exploitable CVEs",
			fmt.Sprintf("%d CVEs have known public exploits. High priority.", exploitable)},
		{"4. Regular Vulnerability Scanning",
			"Integrate ReconX scans into CI/CD for continuous monitoring."},
		{"5. Harden Configurations",
			"Review open ports/services. Remove unnecessary services. Apply principle of least privilege."},
		{"6. Patch Management",
			"Establish regular update cycle. Monitor vendor advisories."},
	}
	for _, r := range recs {
		p.ensureRoomLines(2, bodyLeading)
		p.boldLine(r.title)
		p.bodyLine(r.body)
		p.y -= 4
	}

	p.y -= 6
	p.rule()
	p.y -= headingLeading
	end := "END OF REPORT"
	p.textAt(centeredX(end, headingSize, true), p.y, "F2", headingSize, end)
	p.y -= 6
	p.rule()
}

func yesNo(b bool) string {
	if b {
		return "Yes"
	}
	return "No"
}

func epssLabel(score float64) string {
	if score == 0 {
		return "-"
	}
	return fmt.Sprintf("%.2f", score)
}

// ------------------------------------------------------------ serialize ---

// output serializes the laid-out pages as a PDF 1.4 document:
//
//	1: Catalog          2: Pages tree        3: /F1 Helvetica
//	4: /F2 Helvetica-Bold  5: shared Resources
//	6+2k: Page k        7+2k: Page k contents stream
//
// followed by an xref table with exact byte offsets, a trailer dict and
// %%EOF. All text is emitted inside PDF strings after ASCII sanitization
// and escaping, so attacker-controlled banners cannot inject operators.
func (p *pdfBuilder) output(f *os.File) error {
	if len(p.content) > 0 {
		p.pages = append(p.pages, p.content)
		p.content = nil
	}
	if len(p.pages) == 0 {
		p.pages = append(p.pages, make([]byte, 0))
	}
	n := len(p.pages)

	// Page footers on every page except the cover.
	for i := 1; i < n; i++ {
		footer := fmt.Sprintf("ReconX v%s - page %d of %d", p.version, i+1, n)
		x := centeredX(footer, 8, false)
		p.pages[i] = append(p.pages[i],
			[]byte(fmt.Sprintf("BT /F1 8.0 Tf %.1f 30.0 Td (%s) Tj ET\n", x, pdfString(footer)))...)
	}

	totalObjects := 5 + 2*n
	var buf bytes.Buffer
	offsets := make([]int, 0, totalObjects)

	buf.WriteString("%PDF-1.4\n")
	buf.WriteString("%\xE2\xE3\xCF\xD3\n") // binary comment: file contains binary-safe data

	writeObj := func(body string) {
		offsets = append(offsets, buf.Len())
		buf.WriteString(body)
	}

	writeObj("1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")

	var kids strings.Builder
	for k := 0; k < n; k++ {
		fmt.Fprintf(&kids, "%d 0 R ", 6+2*k)
	}
	writeObj(fmt.Sprintf("2 0 obj\n<< /Type /Pages /Kids [ %s] /Count %d >>\nendobj\n", kids.String(), n))

	writeObj("3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\nendobj\n")
	writeObj("4 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>\nendobj\n")
	writeObj("5 0 obj\n<< /Font << /F1 3 0 R /F2 4 0 R >> >>\nendobj\n")

	for k := 0; k < n; k++ {
		pageObj := 6 + 2*k
		contObj := 7 + 2*k
		writeObj(fmt.Sprintf("%d 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.0f %.0f] /Resources 5 0 R /Contents %d 0 R >>\nendobj\n",
			pageObj, pageWidth, pageHeight, contObj))
		content := p.pages[k]
		offsets = append(offsets, buf.Len())
		buf.WriteString(fmt.Sprintf("%d 0 obj\n<< /Length %d >>\nstream\n", contObj, len(content)))
		buf.Write(content)
		if len(content) == 0 || content[len(content)-1] != '\n' {
			buf.WriteByte('\n')
		}
		buf.WriteString("endstream\nendobj\n")
	}

	xrefOffset := buf.Len()
	buf.WriteString(fmt.Sprintf("xref\n0 %d\n", totalObjects+1))
	buf.WriteString("0000000000 65535 f \n")
	for _, off := range offsets {
		buf.WriteString(fmt.Sprintf("%010d 00000 n \n", off))
	}
	buf.WriteString(fmt.Sprintf("trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n",
		totalObjects+1, xrefOffset))

	_, err := f.Write(buf.Bytes())
	return err
}

// ---------------------------------------------------------- text metrics ---

// helvWidths maps ASCII bytes to Helvetica glyph widths in 1/1000 em per the
// standard Adobe Helvetica AFM. Bytes not in the table default to 556.
var helvWidths = map[byte]float64{
	' ': 278, '!': 278, '"': 355, '#': 556, '$': 556, '%': 889, '&': 667, '\'': 191,
	'(': 333, ')': 333, '*': 389, '+': 584, ',': 278, '-': 333, '.': 278, '/': 278,
	'0': 556, '1': 556, '2': 556, '3': 556, '4': 556, '5': 556, '6': 556, '7': 556,
	'8': 556, '9': 556, ':': 278, ';': 278, '<': 584, '=': 584, '>': 584, '?': 556,
	'@': 1015, 'A': 667, 'B': 667, 'C': 722, 'D': 722, 'E': 667, 'F': 611, 'G': 778,
	'H': 722, 'I': 278, 'J': 500, 'K': 667, 'L': 556, 'M': 833, 'N': 722, 'O': 778,
	'P': 667, 'Q': 778, 'R': 722, 'S': 667, 'T': 611, 'U': 722, 'V': 667, 'W': 944,
	'X': 667, 'Y': 667, 'Z': 611, '[': 278, '\\': 278, ']': 278, '^': 469, '_': 556,
	'`': 333, 'a': 556, 'b': 556, 'c': 500, 'd': 556, 'e': 556, 'f': 278, 'g': 556,
	'h': 556, 'i': 222, 'j': 222, 'k': 500, 'l': 222, 'm': 833, 'n': 556, 'o': 556,
	'p': 556, 'q': 556, 'r': 333, 's': 500, 't': 278, 'u': 556, 'v': 500, 'w': 722,
	'x': 500, 'y': 500, 'z': 500, '{': 334, '|': 260, '}': 334, '~': 584,
}

// textWidthPt estimates the rendered width of s in points. Bold applies a
// slight overestimate (Helvetica-Bold is marginally wider), which keeps
// wrapping and truncation on the safe side.
func textWidthPt(s string, size float64, bold bool) float64 {
	w := 0.0
	for i := 0; i < len(s); i++ {
		if uw, ok := helvWidths[s[i]]; ok {
			w += uw
		} else {
			w += 556
		}
	}
	if bold {
		w *= 1.06
	}
	return w * size / 1000.0
}

// centeredX returns the left x coordinate that centers s in the content area.
func centeredX(s string, size float64, bold bool) float64 {
	x := marginX + (contentWidth-textWidthPt(s, size, bold))/2
	if x < marginX {
		return marginX
	}
	return x
}

// ------------------------------------------------------- sanitize/escape ---

// unicodeToASCII maps common Unicode punctuation and whitespace to ASCII
// equivalents; anything else non-ASCII is dropped by sanitizeASCII.
var unicodeToASCII = map[rune]string{
	'\u2018': "'", '\u2019': "'", '\u201A': "'", '\u201B': "'",
	'\u201C': `"`, '\u201D': `"`, '\u201E': `"`,
	'\u2013': "-", '\u2014': "-", '\u2212': "-",
	'\u2026': "...",
	'\u2022': "*",
	'\u00A0': " ",
	'\t':     " ", '\n': " ", '\r': " ",
	'\u00A9': "(c)", '\u00AE': "(r)", '\u2122': "(tm)",
	'\u2192': "->", '\u00AB': "<<", '\u00BB': ">>",
}

// sanitizeASCII maps well-known Unicode punctuation to ASCII and strips
// every remaining non-ASCII or control character. Scan data (nmap banners,
// service strings, CVE descriptions) is attacker-controlled, so nothing
// outside printable WinAnsi ASCII ever reaches a content stream.
func sanitizeASCII(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if repl, ok := unicodeToASCII[r]; ok {
			b.WriteString(repl)
			continue
		}
		if r >= 0x20 && r <= 0x7E {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// escapePDFString escapes the PDF literal-string specials backslash,
// parenthesis-open and parenthesis-close.
func escapePDFString(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\', '(', ')':
			b.WriteByte('\\')
			b.WriteByte(s[i])
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// pdfString sanitizes and escapes s for safe inclusion in a Tj string.
func pdfString(s string) string {
	return escapePDFString(sanitizeASCII(s))
}

// ---------------------------------------------------------- wrap/truncate ---

// wrapText word-wraps sanitized text to maxWidth, hard-breaking tokens that
// are wider than a full line.
func wrapText(s string, maxWidth, size float64, bold bool) []string {
	s = strings.TrimSpace(sanitizeASCII(s))
	if s == "" {
		return nil
	}
	words := strings.Fields(s)
	var lines []string
	cur := ""
	flush := func() {
		if cur != "" {
			lines = append(lines, cur)
			cur = ""
		}
	}
	for _, word := range words {
		for textWidthPt(word, size, bold) > maxWidth && len(word) > 1 {
			cut := ""
			for i := 1; i <= len(word); i++ {
				if textWidthPt(word[:i], size, bold) > maxWidth {
					break
				}
				cut = word[:i]
			}
			if cut == "" {
				cut = word[:1]
			}
			flush()
			lines = append(lines, cut)
			word = word[len(cut):]
		}
		cand := word
		if cur != "" {
			cand = cur + " " + word
		}
		if textWidthPt(cand, size, bold) <= maxWidth || cur == "" {
			cur = cand
		} else {
			lines = append(lines, cur)
			cur = word
		}
	}
	flush()
	return lines
}

// truncateToWidth hard-truncates sanitized text to maxWidth, suffixing an
// ellipsis when any content was cut.
func truncateToWidth(s string, maxWidth, size float64, bold bool) string {
	s = sanitizeASCII(s)
	if textWidthPt(s, size, bold) <= maxWidth {
		return s
	}
	cut := ""
	for i := 1; i <= len(s); i++ {
		if textWidthPt(s[:i]+"...", size, bold) > maxWidth {
			break
		}
		cut = s[:i]
	}
	return cut + "..."
}
