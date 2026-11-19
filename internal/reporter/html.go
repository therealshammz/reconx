package reporter

import (
	"fmt"
	"html"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/therealshammz/reconx/internal/output"
)

func ExportHTML(scanResults []output.ScanResult, meta output.ScanMeta, outDir string) error {
	if err := os.MkdirAll(outDir, 0755); err != nil {
		return fmt.Errorf("create output dir: %w", err)
	}

	stats := computeStats(scanResults)
	html := buildHTMLReport(scanResults, meta, stats)

	path := filepath.Join(outDir, "report.html")
	if err := os.WriteFile(path, []byte(html), 0644); err != nil {
		return fmt.Errorf("write html report: %w", err)
	}

	fmt.Printf("  [html] wrote %s (%d KB)\n", path, len(html)/1024)
	return nil
}

type reportStats struct {
	TotalHosts     int
	TotalPorts     int
	TotalCVEs      int
	Critical       int
	High           int
	Medium         int
	Low            int
	Info           int
	Exploitable    int
	KEV            int
	MaxCVSS        float64
	MaxEPSS        float64
	ServiceCounts  map[string]int
	VulnTypeCounts map[string]int
	RiskCounts     map[string]int
}

func computeStats(results []output.ScanResult) reportStats {
	s := reportStats{
		ServiceCounts:  make(map[string]int),
		VulnTypeCounts: make(map[string]int),
		RiskCounts:     make(map[string]int),
	}
	s.TotalHosts = len(results)

	for _, host := range results {
		for _, port := range host.Ports {
			s.TotalPorts++
			s.ServiceCounts[port.Service]++
			s.RiskCounts[port.Risk]++

			for _, cve := range port.CVEs {
				s.TotalCVEs++
				switch strings.ToLower(cve.Severity) {
				case "critical":
					s.Critical++
				case "high":
					s.High++
				case "medium":
					s.Medium++
				case "low":
					s.Low++
				default:
					s.Info++
				}
				if cve.HasExploit {
					s.Exploitable++
				}
				if cve.CISAKEV {
					s.KEV++
				}
				if cve.CVSSScore > s.MaxCVSS {
					s.MaxCVSS = cve.CVSSScore
				}
				if cve.EPSSScore > s.MaxEPSS {
					s.MaxEPSS = cve.EPSSScore
				}
				s.VulnTypeCounts[cve.VulnType]++
			}
		}
	}
	return s
}

func buildHTMLReport(results []output.ScanResult, meta output.ScanMeta, stats reportStats) string {
	var b strings.Builder

	b.WriteString(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>ReconX Scan Report - ` + html.EscapeString(meta.Target) + `</title>
<style>
:root {
  --bg-primary: #0D1B2A;
  --bg-secondary: #1B2838;
  --bg-tertiary: #233549;
  --bg-card: #152433;
  --accent: #01696F;
  --accent-light: #018786;
  --text-primary: #E0E6ED;
  --text-secondary: #8899AA;
  --text-muted: #5A6A7A;
  --critical: #DC3545;
  --high: #E8751A;
  --medium: #FFC107;
  --low: #28A745;
  --info: #17A2B8;
  --border: #2A3A4A;
  --shadow: 0 2px 8px rgba(0,0,0,0.3);
  --radius: 8px;
  --sidebar-w: 260px;
}
* { margin: 0; padding: 0; box-sizing: border-box; }
body {
  font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
  background: var(--bg-primary);
  color: var(--text-primary);
  line-height: 1.6;
  display: flex;
  min-height: 100vh;
}
a { color: var(--accent-light); text-decoration: none; }
a:hover { text-decoration: underline; }

/* Sidebar */
.sidebar {
  width: var(--sidebar-w);
  background: var(--bg-secondary);
  border-right: 1px solid var(--border);
  position: fixed;
  top: 0; left: 0; bottom: 0;
  overflow-y: auto;
  z-index: 100;
  transition: transform 0.3s;
  padding: 24px 0;
}
.sidebar-header {
  padding: 0 20px 20px;
  border-bottom: 1px solid var(--border);
  margin-bottom: 12px;
}
.sidebar-header h2 {
  font-size: 1.4rem;
  color: var(--accent-light);
  font-weight: 700;
}
.sidebar-header .version {
  font-size: 0.75rem;
  color: var(--text-muted);
}
.sidebar-nav { list-style: none; }
.sidebar-nav li a {
  display: block;
  padding: 10px 20px;
  color: var(--text-secondary);
  font-size: 0.9rem;
  border-left: 3px solid transparent;
  transition: all 0.2s;
}
.sidebar-nav li a:hover, .sidebar-nav li a.active {
  color: var(--text-primary);
  background: rgba(1,105,111,0.1);
  border-left-color: var(--accent);
  text-decoration: none;
}

/* Main */
.main {
  margin-left: var(--sidebar-w);
  flex: 1;
  padding: 32px;
  max-width: 1200px;
}
.section { margin-bottom: 48px; }
.section-title {
  font-size: 1.5rem;
  font-weight: 600;
  color: var(--accent-light);
  margin-bottom: 20px;
  padding-bottom: 8px;
  border-bottom: 2px solid var(--border);
}

/* Stat Cards */
.stat-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
  gap: 16px;
  margin-bottom: 32px;
}
.stat-card {
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 20px;
  text-align: center;
  box-shadow: var(--shadow);
}
.stat-card .stat-value {
  font-size: 2rem;
  font-weight: 700;
  color: var(--accent-light);
}
.stat-card .stat-label {
  font-size: 0.8rem;
  color: var(--text-secondary);
  text-transform: uppercase;
  letter-spacing: 0.5px;
  margin-top: 4px;
}
.stat-card.critical .stat-value { color: var(--critical); }
.stat-card.high .stat-value { color: var(--high); }
.stat-card.medium .stat-value { color: var(--medium); }
.stat-card.low .stat-value { color: var(--low); }

/* Risk Bar */
.risk-bar-container {
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 24px;
  margin-bottom: 32px;
  box-shadow: var(--shadow);
}
.risk-bar-title {
  font-size: 0.9rem;
  font-weight: 600;
  color: var(--text-secondary);
  margin-bottom: 16px;
}
.risk-bar {
  display: flex;
  height: 32px;
  border-radius: 4px;
  overflow: hidden;
}
.risk-bar-segment { transition: width 0.5s ease; }
.risk-bar-segment.critical { background: var(--critical); }
.risk-bar-segment.high { background: var(--high); }
.risk-bar-segment.medium { background: var(--medium); }
.risk-bar-segment.low { background: var(--low); }
.risk-bar-segment.info { background: var(--info); }
.risk-legend {
  display: flex;
  gap: 20px;
  margin-top: 12px;
  flex-wrap: wrap;
}
.risk-legend-item {
  display: flex;
  align-items: center;
  gap: 6px;
  font-size: 0.8rem;
  color: var(--text-secondary);
}
.risk-legend-dot {
  width: 12px; height: 12px; border-radius: 3px;
}
.risk-legend-dot.critical { background: var(--critical); }
.risk-legend-dot.high { background: var(--high); }
.risk-legend-dot.medium { background: var(--medium); }
.risk-legend-dot.low { background: var(--low); }
.risk-legend-dot.info { background: var(--info); }

/* Search */
.search-bar {
  margin-bottom: 24px;
}
.search-bar input {
  width: 100%;
  padding: 12px 16px;
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  color: var(--text-primary);
  font-size: 0.95rem;
  outline: none;
  transition: border-color 0.2s;
}
.search-bar input:focus {
  border-color: var(--accent);
}
.search-bar input::placeholder {
  color: var(--text-muted);
}

/* Tables */
.table-container {
  overflow-x: auto;
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  box-shadow: var(--shadow);
  margin-bottom: 24px;
}
table {
  width: 100%;
  border-collapse: collapse;
  font-size: 0.85rem;
}
thead th {
  background: var(--bg-secondary);
  color: var(--text-secondary);
  font-weight: 600;
  text-transform: uppercase;
  font-size: 0.75rem;
  letter-spacing: 0.5px;
  padding: 12px 14px;
  text-align: left;
  border-bottom: 2px solid var(--border);
  position: sticky;
  top: 0;
  z-index: 1;
}
tbody td {
  padding: 10px 14px;
  border-bottom: 1px solid var(--border);
  color: var(--text-primary);
}
tbody tr:hover { background: rgba(1,105,111,0.05); }
tbody tr:last-child td { border-bottom: none; }

.badge {
  display: inline-block;
  padding: 2px 10px;
  border-radius: 12px;
  font-size: 0.75rem;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.3px;
}
.badge-critical { background: rgba(220,53,69,0.2); color: var(--critical); }
.badge-high { background: rgba(232,117,26,0.2); color: var(--high); }
.badge-medium { background: rgba(255,193,7,0.2); color: var(--medium); }
.badge-low { background: rgba(40,167,69,0.2); color: var(--low); }
.badge-info { background: rgba(23,162,184,0.2); color: var(--info); }
.badge-yes { background: rgba(220,53,69,0.15); color: var(--critical); }
.badge-no { background: rgba(40,167,69,0.15); color: var(--low); }

/* Host Card */
.host-card {
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  margin-bottom: 20px;
  box-shadow: var(--shadow);
  overflow: hidden;
}
.host-card-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  padding: 16px 20px;
  background: var(--bg-secondary);
  cursor: pointer;
  user-select: none;
  transition: background 0.2s;
}
.host-card-header:hover { background: var(--bg-tertiary); }
.host-card-header .host-ip {
  font-weight: 600;
  font-size: 1rem;
  color: var(--accent-light);
  font-family: 'SF Mono', 'Fira Code', monospace;
}
.host-card-header .host-meta {
  font-size: 0.8rem;
  color: var(--text-secondary);
  display: flex;
  gap: 12px;
}
.host-card-body { padding: 16px 20px; display: none; }
.host-card.open .host-card-body { display: block; }
.host-card-chevron {
  transition: transform 0.2s;
  color: var(--text-muted);
}
.host-card.open .host-card-chevron { transform: rotate(90deg); }

/* Recommendations */
.rec-list {
  list-style: none;
  display: grid;
  gap: 12px;
}
.rec-item {
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-left: 4px solid var(--accent);
  border-radius: var(--radius);
  padding: 16px 20px;
  box-shadow: var(--shadow);
}
.rec-item .rec-title {
  font-weight: 600;
  color: var(--text-primary);
  margin-bottom: 4px;
}
.rec-item .rec-body {
  font-size: 0.85rem;
  color: var(--text-secondary);
}

/* Print */
@media print {
  .sidebar { display: none; }
  .main { margin-left: 0; padding: 20px; }
  body { background: #fff; color: #000; }
  .stat-card, .host-card, .rec-item, .risk-bar-container { box-shadow: none; border: 1px solid #ccc; }
  .host-card-body { display: block !important; }
  .search-bar { display: none; }
}

/* Mobile */
@media (max-width: 768px) {
  .sidebar { transform: translateX(-100%); }
  .sidebar.open { transform: translateX(0); }
  .main { margin-left: 0; padding: 16px; }
  .stat-grid { grid-template-columns: repeat(2, 1fr); }
}
.mobile-nav {
  display: none;
  position: fixed;
  top: 12px; left: 12px;
  z-index: 200;
  background: var(--accent);
  color: #fff;
  border: none;
  border-radius: 6px;
  padding: 8px 14px;
  font-size: 0.9rem;
  cursor: pointer;
}
@media (max-width: 768px) {
  .mobile-nav { display: block; }
}

.no-results {
  text-align: center;
  padding: 40px;
  color: var(--text-muted);
}
</style>
</head>
<body>
<button class="mobile-nav" onclick="toggleSidebar()">&#9776; Menu</button>

<aside class="sidebar" id="sidebar">
  <div class="sidebar-header">
    <h2>ReconX</h2>
    <div class="version">v` + html.EscapeString(meta.ToolVersion) + `</div>
  </div>
  <ul class="sidebar-nav">
    <li><a href="#summary" class="active" onclick="setActive(this)">Executive Summary</a></li>
    <li><a href="#risk" onclick="setActive(this)">Risk Distribution</a></li>
    <li><a href="#hosts" onclick="setActive(this)">Host Details</a></li>
    <li><a href="#cves" onclick="setActive(this)">CVE Findings</a></li>
    <li><a href="#exploits" onclick="setActive(this)">Exploit Inventory</a></li>
    <li><a href="#recommendations" onclick="setActive(this)">Recommendations</a></li>
  </ul>
</aside>

<main class="main">
  <section class="section" id="summary">
    <h1 class="section-title">Executive Summary</h1>
    <p style="color: var(--text-secondary); margin-bottom: 24px;">
      Target: <strong>` + html.EscapeString(meta.Target) + `</strong> &middot;
      Profile: <strong>` + html.EscapeString(meta.Profile) + `</strong> &middot;
      Ports: <strong>` + html.EscapeString(meta.Ports) + `</strong> &middot;
      Generated: <strong>` + html.EscapeString(meta.GeneratedAt.Format(time.RFC1123)) + `</strong>
    </p>
    <div class="stat-grid">
      <div class="stat-card"><div class="stat-value">` + fmtInt(stats.TotalHosts) + `</div><div class="stat-label">Hosts</div></div>
      <div class="stat-card"><div class="stat-value">` + fmtInt(stats.TotalPorts) + `</div><div class="stat-label">Open Ports</div></div>
      <div class="stat-card"><div class="stat-value">` + fmtInt(stats.TotalCVEs) + `</div><div class="stat-label">CVEs</div></div>
      <div class="stat-card critical"><div class="stat-value">` + fmtInt(stats.Critical) + `</div><div class="stat-label">Critical</div></div>
      <div class="stat-card high"><div class="stat-value">` + fmtInt(stats.High) + `</div><div class="stat-label">High</div></div>
      <div class="stat-card medium"><div class="stat-value">` + fmtInt(stats.Exploitable) + `</div><div class="stat-label">Exploitable</div></div>
      <div class="stat-card low"><div class="stat-value">` + fmtInt(stats.KEV) + `</div><div class="stat-label">CISA KEV</div></div>
    </div>
  </section>

  <section class="section" id="risk">
    <h2 class="section-title">Risk Distribution</h2>
    ` + buildRiskBar(stats) + `
  </section>

  <section class="section" id="hosts">
    <h2 class="section-title">Host Details</h2>
    <div class="search-bar">
      <input type="text" id="hostSearch" placeholder="Filter hosts by IP, hostname, or OS..." oninput="filterHosts()">
    </div>
    ` + buildHostCards(results) + `
    <div class="no-results" id="hostNoResults" style="display:none;">No hosts match your filter.</div>
  </section>

  <section class="section" id="cves">
    <h2 class="section-title">CVE Findings</h2>
    <div class="search-bar">
      <input type="text" id="cveSearch" placeholder="Filter CVEs by ID, description, service, or host..." oninput="filterCVEs()">
    </div>
    ` + buildCVETable(results) + `
    <div class="no-results" id="cveNoResults" style="display:none;">No CVEs match your filter.</div>
  </section>

  <section class="section" id="exploits">
    <h2 class="section-title">Exploit Inventory</h2>
    ` + buildExploitTable(results) + `
  </section>

  <section class="section" id="recommendations">
    <h2 class="section-title">Recommendations</h2>
    ` + buildRecommendations(results, stats) + `
  </section>
</main>

<script>
function toggleSidebar() {
  document.getElementById('sidebar').classList.toggle('open');
}

function setActive(el) {
  document.querySelectorAll('.sidebar-nav a').forEach(function(a) { a.classList.remove('active'); });
  el.classList.add('active');
}

document.querySelectorAll('.host-card-header').forEach(function(header) {
  header.addEventListener('click', function() {
    this.parentElement.classList.toggle('open');
  });
});

function filterHosts() {
  var q = document.getElementById('hostSearch').value.toLowerCase();
  var cards = document.querySelectorAll('.host-card');
  var any = false;
  cards.forEach(function(card) {
    var text = card.getAttribute('data-search') || '';
    if (q === '' || text.indexOf(q) >= 0) {
      card.style.display = '';
      any = true;
    } else {
      card.style.display = 'none';
    }
  });
  document.getElementById('hostNoResults').style.display = any ? 'none' : '';
}

function filterCVEs() {
  var q = document.getElementById('cveSearch').value.toLowerCase();
  var rows = document.querySelectorAll('#cveTable tbody tr');
  var any = false;
  rows.forEach(function(row) {
    var text = row.getAttribute('data-search') || '';
    if (q === '' || text.indexOf(q) >= 0) {
      row.style.display = '';
      any = true;
    } else {
      row.style.display = 'none';
    }
  });
  document.getElementById('cveNoResults').style.display = any ? 'none' : '';
}
</script>
</body>
</html>`)

	return b.String()
}

func fmtInt(n int) string {
	s := ""
	if n == 0 {
		return "0"
	}
	val := n
	for val > 0 {
		s = string(rune('0'+val%10)) + s
		val /= 10
	}
	return s
}

func buildRiskBar(stats reportStats) string {
	total := stats.Critical + stats.High + stats.Medium + stats.Low + stats.Info
	if total == 0 {
		return `<div class="risk-bar-container"><div class="risk-bar-title">No CVE data available</div></div>`
	}
	pCritical := float64(stats.Critical) / float64(total) * 100
	pHigh := float64(stats.High) / float64(total) * 100
	pMedium := float64(stats.Medium) / float64(total) * 100
	pLow := float64(stats.Low) / float64(total) * 100
	pInfo := float64(stats.Info) / float64(total) * 100

	var b strings.Builder
	b.WriteString(`<div class="risk-bar-container">
    <div class="risk-bar-title">Severity Distribution (` + fmtInt(total) + ` total CVEs)</div>
    <div class="risk-bar">`)
	for _, seg := range []struct {
		pct   float64
		class string
	}{
		{pCritical, "critical"}, {pHigh, "high"}, {pMedium, "medium"},
		{pLow, "low"}, {pInfo, "info"},
	} {
		if seg.pct > 0 {
			b.WriteString(fmt.Sprintf(`<div class="risk-bar-segment %s" style="width:%.1f%%"></div>`, seg.class, seg.pct))
		}
	}
	b.WriteString(`</div>
    <div class="risk-legend">`)
	for _, item := range []struct {
		label string
		count int
		class string
	}{
		{"Critical", stats.Critical, "critical"}, {"High", stats.High, "high"},
		{"Medium", stats.Medium, "medium"}, {"Low", stats.Low, "low"}, {"Info", stats.Info, "info"},
	} {
		b.WriteString(fmt.Sprintf(
			`<div class="risk-legend-item"><div class="risk-legend-dot %s"></div>%s: %d</div>`,
			item.class, item.label, item.count,
		))
	}
	b.WriteString(`</div></div>`)
	return b.String()
}

func buildHostCards(results []output.ScanResult) string {
	var b strings.Builder
	for _, host := range results {
		searchText := host.IP + " " + host.Hostname
		for _, os := range host.OS {
			searchText += " " + os.Name + " " + os.Family
		}
		hostname := host.Hostname
		if hostname == "" {
			hostname = "-"
		}
		osStr := "-"
		if len(host.OS) > 0 {
			osStr = host.OS[0].Name
		}

		b.WriteString(fmt.Sprintf(`
<div class="host-card" data-search="%s">
  <div class="host-card-header">
    <div>
      <span class="host-ip">%s</span>
      <span style="color:var(--text-muted);margin:0 8px;">|</span>
      <span style="color:var(--text-secondary);">%s</span>
      <span style="color:var(--text-muted);margin:0 8px;">|</span>
      <span style="color:var(--text-secondary);">OS: %s</span>
    </div>
    <span class="host-card-chevron">&#9654;</span>
  </div>
  <div class="host-card-body">
    <div class="table-container">
      <table>
        <thead><tr><th>Port</th><th>Protocol</th><th>Service</th><th>Product</th><th>Version</th><th>Risk</th><th>CVEs</th></tr></thead>
        <tbody>`,
			html.EscapeString(searchText), html.EscapeString(host.IP),
			html.EscapeString(hostname), html.EscapeString(osStr),
		))

		for _, port := range host.Ports {
			riskBadge := riskBadge(port.Risk)
			cveCount := len(port.CVEs)
			cveStr := fmtInt(cveCount)
			if cveCount == 0 {
				cveStr = "-"
			}
			b.WriteString(fmt.Sprintf(`
          <tr>
            <td>%d/%s</td>
            <td>%s</td>
            <td>%s</td>
            <td>%s</td>
            <td>%s</td>
            <td>%s</td>
          </tr>`,
				port.Port, port.Protocol,
				html.EscapeString(port.Service),
				html.EscapeString(port.Product),
				html.EscapeString(port.Version),
				riskBadge, cveStr,
			))
		}
		b.WriteString(`</tbody></table></div></div></div>`)
	}
	return b.String()
}

func buildCVETable(results []output.ScanResult) string {
	var b strings.Builder
	b.WriteString(`<div class="table-container"><table id="cveTable"><thead><tr>
<th>Host</th><th>Port</th><th>CVE ID</th><th>CVSS</th><th>Severity</th>
<th>Type</th><th>Exploit</th><th>KEV</th><th>EPSS</th><th>Description</th>
</tr></thead><tbody>`)

	for _, host := range results {
		for _, port := range host.Ports {
			for _, cve := range port.CVEs {
				searchText := host.IP + " " + cve.ID + " " + cve.Description + " " + port.Service + " " + cve.VulnType
				exploitBadge := `<span class="badge badge-no">No</span>`
				if cve.HasExploit {
					exploitBadge = `<span class="badge badge-yes">Yes</span>`
				}
				kevBadge := `<span class="badge badge-no">No</span>`
				if cve.CISAKEV {
					kevBadge = `<span class="badge badge-yes">Yes</span>`
				}
				epssVal := fmt.Sprintf("%.2f", cve.EPSSScore)
				if cve.EPSSScore == 0 {
					epssVal = "-"
				}

				b.WriteString(fmt.Sprintf(`
<tr data-search="%s">
  <td style="font-family:monospace;">%s</td>
  <td>%d</td>
  <td><strong>%s</strong></td>
  <td>%.1f</td>
  <td>%s</td>
  <td><span class="badge badge-info">%s</span></td>
  <td>%s</td>
  <td>%s</td>
  <td>%s</td>
  <td style="max-width:300px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;" title="%s">%s</td>
</tr>`,
					html.EscapeString(searchText),
					html.EscapeString(host.IP), port.Port,
					html.EscapeString(cve.ID), cve.CVSSScore,
					severityBadge(cve.Severity),
					html.EscapeString(cve.VulnType),
					exploitBadge, kevBadge, epssVal,
					html.EscapeString(cve.Description),
					html.EscapeString(truncateStr(cve.Description, 80)),
				))
			}
		}
	}
	b.WriteString(`</tbody></table></div>`)
	return b.String()
}

func buildExploitTable(results []output.ScanResult) string {
	var b strings.Builder
	b.WriteString(`<div class="table-container"><table><thead><tr>
<th>Host</th><th>Port</th><th>CVE ID</th><th>Severity</th><th>CVSS</th><th>KEV</th><th>EPSS</th><th>PoC Repos</th>
</tr></thead><tbody>`)

	hasExploits := false
	for _, host := range results {
		for _, port := range host.Ports {
			for _, cve := range port.CVEs {
				if !cve.HasExploit && !cve.CISAKEV {
					continue
				}
				hasExploits = true
				pocStr := "-"
				if len(cve.PoCRepos) > 0 {
					parts := make([]string, 0, len(cve.PoCRepos))
					for _, repo := range cve.PoCRepos {
						parts = append(parts, fmt.Sprintf(
							`<a href="%s" target="_blank" rel="noopener">%s</a>`,
							html.EscapeString(repo.URL), html.EscapeString(repo.Name),
						))
					}
					pocStr = strings.Join(parts, ", ")
				}

				kevBadge := `<span class="badge badge-no">No</span>`
				if cve.CISAKEV {
					kevBadge = `<span class="badge badge-yes">Yes</span>`
				}

				b.WriteString(fmt.Sprintf(`
<tr>
  <td style="font-family:monospace;">%s</td>
  <td>%d</td>
  <td><strong>%s</strong></td>
  <td>%s</td>
  <td>%.1f</td>
  <td>%s</td>
  <td>%.2f</td>
  <td>%s</td>
</tr>`,
					html.EscapeString(host.IP), port.Port,
					html.EscapeString(cve.ID),
					severityBadge(cve.Severity), cve.CVSSScore,
					kevBadge, cve.EPSSScore, pocStr,
				))
			}
		}
	}

	if !hasExploits {
		b.WriteString(`<tr><td colspan="8" style="text-align:center;color:var(--text-muted);padding:32px;">No exploitable vulnerabilities or KEV-listed CVEs found.</td></tr>`)
	}
	b.WriteString(`</tbody></table></div>`)
	return b.String()
}

func buildRecommendations(results []output.ScanResult, stats reportStats) string {
	var b strings.Builder
	b.WriteString(`<ul class="rec-list">`)

	recs := generateRecs(results, stats)
	for _, rec := range recs {
		b.WriteString(fmt.Sprintf(`
<li class="rec-item">
  <div class="rec-title">%s</div>
  <div class="rec-body">%s</div>
</li>`, html.EscapeString(rec.Title), html.EscapeString(rec.Body)))
	}

	b.WriteString(`</ul>`)
	return b.String()
}

type recommendation struct {
	Title string
	Body  string
}

func generateRecs(results []output.ScanResult, stats reportStats) []recommendation {
	var recs []recommendation

	if stats.Critical > 0 {
		recs = append(recs, recommendation{
			Title: "Address Critical Vulnerabilities Immediately",
			Body:  fmt.Sprintf("%d critical CVEs were identified. Prioritize patching these vulnerabilities immediately as they pose the highest risk of compromise.", stats.Critical),
		})
	}

	if stats.KEV > 0 {
		recs = append(recs, recommendation{
			Title: "Patch CISA Known Exploited Vulnerabilities",
			Body:  fmt.Sprintf("%d vulnerabilities are listed in CISA's Known Exploited Vulnerabilities catalog. These are actively exploited in the wild and must be remediated on an emergency basis.", stats.KEV),
		})
	}

	if stats.Exploitable > 0 {
		recs = append(recs, recommendation{
			Title: "Remediate Exploitable Vulnerabilities",
			Body:  fmt.Sprintf("%d CVEs have known public exploits available. Attackers have ready access to working exploit code, making these vulnerabilities urgent to patch.", stats.Exploitable),
		})
	}

	hasOutdated := false
	for _, host := range results {
		for _, port := range host.Ports {
			if port.Version != "" && len(port.CVEs) > 0 {
				hasOutdated = true
				break
			}
		}
	}
	if hasOutdated {
		recs = append(recs, recommendation{
			Title: "Update Outdated Services",
			Body:  "Several services are running outdated versions with known vulnerabilities. Establish a regular patch management cycle to keep all services updated.",
		})
	}

	recs = append(recs, recommendation{
		Title: "Implement Regular Vulnerability Scanning",
		Body:  "Integrate ReconX into your CI/CD pipeline or schedule periodic scans to detect new vulnerabilities as they are disclosed. Continuous monitoring is essential for maintaining security posture.",
	})

	recs = append(recs, recommendation{
		Title: "Review and Harden Service Configurations",
		Body:  "Review open ports and running services. Disable unnecessary services, implement network segmentation, and ensure proper firewall rules are in place to reduce attack surface.",
	})

	return recs
}

func severityBadge(severity string) string {
	switch strings.ToLower(severity) {
	case "critical":
		return `<span class="badge badge-critical">Critical</span>`
	case "high":
		return `<span class="badge badge-high">High</span>`
	case "medium":
		return `<span class="badge badge-medium">Medium</span>`
	case "low":
		return `<span class="badge badge-low">Low</span>`
	default:
		return `<span class="badge badge-info">Info</span>`
	}
}

func riskBadge(risk string) string {
	switch strings.ToLower(risk) {
	case "critical":
		return `<span class="badge badge-critical">Critical</span>`
	case "high":
		return `<span class="badge badge-high">High</span>`
	case "medium":
		return `<span class="badge badge-medium">Medium</span>`
	case "low":
		return `<span class="badge badge-low">Low</span>`
	default:
		return `<span class="badge badge-info">Info</span>`
	}
}

func truncateStr(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}
