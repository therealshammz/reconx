package intel

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/therealshammz/reconx/internal/output"
)

// nvdBaseURL is a package-level var so tests can point the NVD client at a
// local httptest server.
var nvdBaseURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

// NVD retry pacing. Package-level vars so tests can shorten them.
var (
	nvdGenericRetryDelay = 5 * time.Second  // ordinary failures: one retry
	nvdRateLimitDelay    = 10 * time.Second // 429: up to two retries
)

// maxJSONBodyBytes caps remote JSON API response bodies fed to
// json.Decoder (NVD, EPSS, nomi-sec, ExploitDB, GitHub). An oversized or
// truncated body fails to decode, which the existing error paths handle.
const maxJSONBodyBytes = 5 << 20

// errNVDNotFound marks an NVD 404 response — typically a cpeName query for a
// CPE whose version component is empty. Callers fall back to keywordSearch.
var errNVDNotFound = errors.New("nvd: not found")

var cpeOverrides = map[string]string{
	"openssh":       "openbsd:openssh",
	"apache":        "apache:http_server",
	"nginx":         "nginx:nginx",
	"mysql":         "mysql:mysql",
	"postgresql":    "postgresql:postgresql",
	"redis":         "redis:redis",
	"mongodb":       "mongodb:mongodb",
	"samba":         "samba:samba",
	"openssl":       "openssl:openssl",
	"bind":          "isc:bind",
	"tomcat":        "apache:tomcat",
	"wordpress":     "wordpress:wordpress",
	"drupal":        "drupal:drupal",
	"proftpd":       "proftpd:proftpd",
	"vsftpd":        "vsftpd_project:vsftpd",
	"iis":           "microsoft:internet_information_services",
	"mssql":         "microsoft:sql_server",
	"elasticsearch": "elastic:elasticsearch",
	"glassfish":     "sun:glassfish_server",
	"jetty":         "eclipse:jetty",
	"jenkins":       "cloudbees:jenkins",
	"phpmyadmin":    "phpmyadmin:phpmyadmin",
	"java":          "oracle:java",
}

var vulnTypePatterns = map[string][]string{
	"RCE":           {"remote code execution", "execute arbitrary code", "command injection"},
	"SQLi":          {"sql injection"},
	"LFI/RFI":       {"local file inclusion", "path traversal", "directory traversal"},
	"XXE":           {"xml external entity"},
	"SSRF":          {"server-side request forgery"},
	"Auth Bypass":   {"authentication bypass", "unauthenticated"},
	"PrivEsc":       {"privilege escalation"},
	"Mem Corrupt":   {"buffer overflow", "heap overflow", "use-after-free", "memory corruption"},
	"Info Leak":     {"information disclosure", "information leak"},
	"DoS":           {"denial of service", "crash", "resource exhaustion"},
	"XSS":           {"cross-site scripting"},
	"CSRF":          {"cross-site request forgery"},
	"Open Redirect": {"open redirect"},
	"NTLM Relay":    {"ntlm relay", "relay attack"},
	"Crypto Weak":   {"weak cipher", "tls downgrade"},
}

// cveQueryContext carries a port's product/version context through the NVD
// query and the CVE filtering pipeline.
type cveQueryContext struct {
	CPEName string // CPE 2.3 string sent as the cpeName query parameter
	Product string // product detected on the port (e.g. "OpenSSH")
	Version string // version detected on the port (e.g. "10.2p1 Debian")
}

type nvdResponse struct {
	Vulnerabilities []nvdVulnItem `json:"vulnerabilities"`
	TotalResults    int           `json:"totalResults"`
	ResultsPerPage  int           `json:"resultsPerPage"`
	StartIndex      int           `json:"startIndex"`
}

type nvdVulnItem struct {
	CVE nvdCVE `json:"cve"`
}

type nvdCVE struct {
	ID             string             `json:"id"`
	Descriptions   []nvdDescription   `json:"descriptions"`
	Metrics        *nvdMetrics        `json:"metrics"`
	References     []nvdReference     `json:"references"`
	VulnStatus     string             `json:"vulnStatus"`
	CISAExploitAdd string             `json:"cisaExploitAdd,omitempty"`
	Configurations []nvdConfiguration `json:"configurations,omitempty"`
}

type nvdDescription struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

// nvdConfiguration models one entry of an NVD CVE's "configurations" array.
type nvdConfiguration struct {
	Nodes []nvdNode `json:"nodes"`
}

type nvdNode struct {
	Operator string        `json:"operator"`
	Negate   bool          `json:"negate"`
	CPEMatch []nvdCPEMatch `json:"cpeMatch"`
}

// nvdCPEMatch models one CPE match criteria with its optional version bounds.
type nvdCPEMatch struct {
	Vulnerable            bool   `json:"vulnerable"`
	Criteria              string `json:"criteria"`
	VersionStartIncluding string `json:"versionStartIncluding,omitempty"`
	VersionStartExcluding string `json:"versionStartExcluding,omitempty"`
	VersionEndIncluding   string `json:"versionEndIncluding,omitempty"`
	VersionEndExcluding   string `json:"versionEndExcluding,omitempty"`
}

type nvdMetrics struct {
	CVSSMetricV31 []nvdCVSSData `json:"cvssMetricV31,omitempty"`
	CVSSMetricV30 []nvdCVSSData `json:"cvssMetricV30,omitempty"`
	CVSSMetricV2  []nvdCVSSData `json:"cvssMetricV2,omitempty"`
}

type nvdCVSSData struct {
	CVSSData *nvdCVSSDetails `json:"cvssData,omitempty"`
}

type nvdCVSSDetails struct {
	BaseScore    float64 `json:"baseScore"`
	BaseSeverity string  `json:"baseSeverity"`
	VectorString string  `json:"vectorString"`
	Version      string  `json:"version"`
}

type nvdReference struct {
	URL    string   `json:"url"`
	Tags   []string `json:"tags,omitempty"`
	Source string   `json:"source,omitempty"`
}

func EnrichWithCVEs(scanResults []output.ScanResult, apiKey string, verbose bool) error {
	client := &http.Client{Timeout: 15 * time.Second}

	delay := 700 * time.Millisecond
	if apiKey != "" {
		delay = 250 * time.Millisecond
	}

	for i := range scanResults {
		for j := range scanResults[i].Ports {
			port := &scanResults[i].Ports[j]
			// Skip if no product/version AND no CPE
			if (port.Product == "" || port.Version == "") && port.CPE == "" {
				continue
			}
			if err := queryCVEsForPort(client, port, apiKey, delay, verbose); err != nil {
				if verbose {
					fmt.Fprintf(os.Stderr, "[CVE] error querying %s:%d (%s %s): %v\n",
						scanResults[i].IP, port.Port, port.Product, port.Version, err)
				}
			}
		}
	}
	return nil
}

func queryCVEsForPort(client *http.Client, port *output.PortResult, apiKey string, delay time.Duration, verbose bool) error {
	// Use nmap-provided CPE if available, otherwise build one
	cpeStr := ""
	if port.CPE != "" {
		cpeStr = normalizeCPE(port.CPE)
	}
	if cpeStr == "" {
		cpeStr = buildCPE(port.Product, port.Version)
	}

	ctx := cveQueryContext{
		CPEName: cpeStr,
		Product: port.Product,
		Version: port.Version,
	}

	params := url.Values{}
	params.Set("cpeName", cpeStr)
	// 50 CVEs per port max — an intentional Python-parity cap;
	// pagination is deliberately not implemented yet.
	params.Set("resultsPerPage", "50")

	reqURL := nvdBaseURL + "?" + params.Encode()

	if verbose {
		fmt.Fprintf(os.Stderr, "[CVE] querying %s/%s -> %s\n", port.Product, port.Version, cpeStr)
	}

	cves, err := fetchNVD(client, reqURL, apiKey, ctx)
	if err != nil && !errors.Is(err, errNVDNotFound) {
		return err
	}

	// A versionless CPE makes NVD's cpeName query fail with 404, and some
	// valid CPEs simply match no CVEs. In both cases retry with a
	// keywordSearch on product + version, mirroring the Python reference.
	if (errors.Is(err, errNVDNotFound) || len(cves) == 0) && strings.TrimSpace(port.Product) != "" {
		if verbose {
			fmt.Fprintf(os.Stderr, "[CVE] cpeName query empty for %s, retrying with keywordSearch\n", cpeStr)
		}
		// Pace the fallback query like the initial one instead of firing
		// the two requests back-to-back.
		time.Sleep(delay)
		kwCVEs, kwErr := fetchNVD(client, keywordSearchURL(port.Product, port.Version), apiKey, ctx)
		if kwErr != nil {
			return kwErr
		}
		cves = kwCVEs
	} else if err != nil {
		// 404 with no product name to fall back on.
		return err
	}

	port.CVEs = cves

	time.Sleep(delay)
	return nil
}

// keywordSearchURL builds an NVD keywordSearch request for a product and
// version (params: keywordSearch, resultsPerPage=15), mirroring the Python
// fallback: the search term is the product plus the first version token.
func keywordSearchURL(product, version string) string {
	keyword := strings.TrimSpace(product)
	if v := strings.TrimSpace(version); v != "" {
		keyword = strings.TrimSpace(product + " " + strings.SplitN(v, " ", 2)[0])
	}
	params := url.Values{}
	params.Set("keywordSearch", keyword)
	params.Set("resultsPerPage", "15")
	return nvdBaseURL + "?" + params.Encode()
}

// normalizeCPE converts CPE 2.2 URI format (cpe:/a:vendor:product:version) to
// CPE 2.3 formatted string (cpe:2.3:a:vendor:product:version:*:*:*:*:*:*:*)
func normalizeCPE(cpe string) string {
	cpe = strings.TrimSpace(cpe)
	// Already CPE 2.3 format
	if strings.HasPrefix(cpe, "cpe:2.3:") {
		return cpe
	}
	// Convert CPE 2.2 URI: cpe:/a:vendor:product:version:...
	// to CPE 2.3:          cpe:2.3:a:vendor:product:version:*:*:*:*:*:*:*
	if strings.HasPrefix(cpe, "cpe:/") {
		// Remove "cpe:/" prefix
		rest := cpe[5:] // e.g. "a:vendor:product:version"
		parts := strings.SplitN(rest, ":", 4)
		if len(parts) >= 3 {
			partType := parts[0] // a, o, h
			vendor := parts[1]   // vendor
			product := parts[2]  // product
			version := ""
			if len(parts) > 3 {
				raw := parts[3]
				// Clean version - take only up to first colon
				version = strings.SplitN(raw, ":", 2)[0]
			}
			if version != "" {
				return fmt.Sprintf("cpe:2.3:%s:%s:%s:%s:*:*:*:*:*:*:*", partType, vendor, product, version)
			}
			return fmt.Sprintf("cpe:2.3:%s:%s:%s:*:*:*:*:*:*:*:*", partType, vendor, product)
		}
	}
	return ""
}

func buildCPE(product, version string) string {
	prodLower := strings.ToLower(product)

	vendor := product
	for k, v := range cpeOverrides {
		if strings.Contains(prodLower, k) {
			vendor = v
			break
		}
	}

	if !strings.Contains(vendor, ":") {
		vendor = strings.ReplaceAll(strings.ReplaceAll(vendor, " ", "_"), "-", "_")
		vendor = vendor + ":" + vendor
	}

	ver := strings.TrimSpace(version)
	ver = strings.SplitN(ver, " ", 2)[0]
	ver = strings.SplitN(ver, "-", 2)[0]

	cpe := fmt.Sprintf("cpe:2.3:a:%s:%s:*:*:*:*:*:*:*:*", vendor, ver)
	return cpe
}

// fetchNVD queries the NVD CVE API and runs the version/description filter
// pipeline on the results. Rate-limit (429) responses are retried up to
// twice with a 10s backoff; 5xx and network failures get a single 5s
// retry. Other 4xx responses return immediately — a 404 (versionless CPE,
// with a keywordSearch fallback waiting) or a 403 (bad API key) is
// deterministic, so retrying only burns a request and a backoff.
func fetchNVD(client *http.Client, urlStr, apiKey string, ctx cveQueryContext) ([]output.CVEResult, error) {
	const (
		maxGenericRetries = 1 // ordinary failures: one retry
		maxRateLimitTries = 3 // 429: initial try plus two retries
	)

	var lastErr error
	genericRetries := 0
	rateLimitTries := 0

	for {
		req, err := http.NewRequest("GET", urlStr, nil)
		if err != nil {
			return nil, fmt.Errorf("create request: %w", err)
		}
		req.Header.Set("User-Agent", "reconx/2.0")
		if apiKey != "" {
			req.Header.Set("apiKey", apiKey)
		}

		resp, err := client.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("http request: %w", err)
			if genericRetries >= maxGenericRetries {
				return nil, lastErr
			}
			genericRetries++
			time.Sleep(nvdGenericRetryDelay)
			continue
		}

		if resp.StatusCode == http.StatusOK {
			cves, err := decodeAndFilterNVD(resp.Body, ctx)
			resp.Body.Close()
			if err != nil {
				return nil, err
			}
			return cves, nil
		}

		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		resp.Body.Close()

		if resp.StatusCode == http.StatusTooManyRequests {
			lastErr = fmt.Errorf("NVD API rate limited (429)")
			rateLimitTries++
			if rateLimitTries >= maxRateLimitTries {
				return nil, lastErr
			}
			time.Sleep(nvdRateLimitDelay)
			continue
		}

		lastErr = fmt.Errorf("NVD API returned %d: %s", resp.StatusCode, string(body))
		if resp.StatusCode == http.StatusNotFound {
			// Wrap so callers can detect the versionless-CPE case and
			// fall back to keywordSearch.
			lastErr = fmt.Errorf("%w: %v", errNVDNotFound, lastErr)
		}
		if resp.StatusCode >= 400 && resp.StatusCode < 500 {
			// Deterministic client error — retrying cannot fix it.
			return nil, lastErr
		}
		if genericRetries >= maxGenericRetries {
			return nil, lastErr
		}
		genericRetries++
		time.Sleep(nvdGenericRetryDelay)
	}
}

// decodeAndFilterNVD decodes an NVD API response body and runs the CVE
// filtering pipeline over it.
func decodeAndFilterNVD(r io.Reader, ctx cveQueryContext) ([]output.CVEResult, error) {
	var nvdResp nvdResponse
	if err := json.NewDecoder(io.LimitReader(r, maxJSONBodyBytes)).Decode(&nvdResp); err != nil {
		return nil, fmt.Errorf("decode NVD response: %w", err)
	}
	return filterCVEItems(nvdResp.Vulnerabilities, ctx), nil
}

// isValidCVEID reports whether id matches the canonical CVE identifier
// format CVE-YYYY-NNNN... (case-insensitive prefix; the sequence must be
// at least four digits). NVD returns uppercase IDs, but lowercase variants
// are accepted. CVE IDs are remote-controlled data, and every downstream
// consumer — nomi-sec URL paths, EPSS batch queries, msfconsole -x and
// searchsploit arguments, staged exploit directory names — trusts this
// shape, so malformed IDs are dropped at the parse boundary instead.
func isValidCVEID(id string) bool {
	// Minimum length: "CVE-0000-0000" (4-digit year, 4-digit sequence).
	if len(id) < len("CVE-0000-0000") {
		return false
	}
	if !strings.EqualFold(id[:3], "CVE") || id[3] != '-' || id[8] != '-' {
		return false
	}
	for i := 4; i < 8; i++ {
		if !isDigit(id[i]) {
			return false
		}
	}
	for i := 9; i < len(id); i++ {
		if !isDigit(id[i]) {
			return false
		}
	}
	return true
}

func parseCVEItem(item nvdVulnItem) output.CVEResult {
	cve := output.CVEResult{
		ID:         item.CVE.ID,
		VulnStatus: item.CVE.VulnStatus,
	}

	for _, desc := range item.CVE.Descriptions {
		if desc.Lang == "en" {
			cve.Description = desc.Value
			break
		}
	}
	if cve.Description == "" && len(item.CVE.Descriptions) > 0 {
		cve.Description = item.CVE.Descriptions[0].Value
	}

	cve.VulnType = classifyVulnType(cve.Description)

	extractCVSS(&cve, item.CVE.Metrics)

	cve.CISAKEV = item.CVE.CISAExploitAdd != ""

	for _, ref := range item.CVE.References {
		r := output.Reference{
			URL:  ref.URL,
			Tags: ref.Tags,
		}
		cve.References = append(cve.References, r)
		if hasExploitRef(ref) {
			cve.HasExploit = true
		}
	}

	return cve
}

func extractCVSS(cve *output.CVEResult, metrics *nvdMetrics) {
	if metrics == nil {
		cve.Severity = "N/A"
		return
	}

	if len(metrics.CVSSMetricV31) > 0 && metrics.CVSSMetricV31[0].CVSSData != nil {
		d := metrics.CVSSMetricV31[0].CVSSData
		cve.CVSSScore = d.BaseScore
		if d.BaseSeverity != "" {
			cve.Severity = convertSeverity(d.BaseSeverity)
		} else {
			cve.Severity = severityFromV3Score(d.BaseScore)
		}
		cve.AttackVector = d.VectorString
		return
	}
	if len(metrics.CVSSMetricV30) > 0 && metrics.CVSSMetricV30[0].CVSSData != nil {
		d := metrics.CVSSMetricV30[0].CVSSData
		cve.CVSSScore = d.BaseScore
		if d.BaseSeverity != "" {
			cve.Severity = convertSeverity(d.BaseSeverity)
		} else {
			cve.Severity = severityFromV3Score(d.BaseScore)
		}
		cve.AttackVector = d.VectorString
		return
	}
	if len(metrics.CVSSMetricV2) > 0 && metrics.CVSSMetricV2[0].CVSSData != nil {
		d := metrics.CVSSMetricV2[0].CVSSData
		cve.CVSSScore = d.BaseScore
		if d.BaseSeverity != "" {
			cve.Severity = convertSeverity(d.BaseSeverity)
		} else {
			// Many v2-only CVEs carry no baseSeverity — derive it from the
			// score so severity tallies don't end up under "".
			cve.Severity = severityFromV2Score(d.BaseScore)
		}
		cve.AttackVector = d.VectorString
		return
	}

	cve.Severity = "N/A"
}

// severityFromV2Score derives a severity label from a CVSS v2 base score.
// The v2 scale only rates LOW/MEDIUM/HIGH — there is no CRITICAL band.
func severityFromV2Score(score float64) string {
	switch {
	case score >= 7.0:
		return "High"
	case score >= 4.0:
		return "Medium"
	default:
		return "Low"
	}
}

// severityFromV3Score derives a severity label from a CVSS v3 base score
// for metric blocks that carry no baseSeverity field.
func severityFromV3Score(score float64) string {
	switch {
	case score >= 9.0:
		return "Critical"
	case score >= 7.0:
		return "High"
	case score >= 4.0:
		return "Medium"
	default:
		return "Low"
	}
}

func convertSeverity(s string) string {
	switch strings.ToUpper(s) {
	case "NONE":
		return "None"
	case "LOW":
		return "Low"
	case "MEDIUM":
		return "Medium"
	case "HIGH":
		return "High"
	case "CRITICAL":
		return "Critical"
	default:
		return s
	}
}

func classifyVulnType(desc string) string {
	descLower := strings.ToLower(desc)
	seen := make(map[string]bool)
	var types []string

	for vtype, patterns := range vulnTypePatterns {
		for _, pat := range patterns {
			if strings.Contains(descLower, pat) {
				if !seen[vtype] {
					seen[vtype] = true
					types = append(types, vtype)
				}
				break
			}
		}
	}

	if len(types) == 0 {
		return "Other"
	}
	return strings.Join(types, ", ")
}

func hasExploitRef(ref nvdReference) bool {
	for _, tag := range ref.Tags {
		if strings.EqualFold(tag, "Exploit") || strings.EqualFold(tag, "Third Party Advisory") {
			return true
		}
	}
	expPatterns := []string{
		"exploit-db", "exploitdb", "/exploit/",
		"metasploit", "packetstorm", "0day.today",
		"github.com", "poc", "proof of concept",
	}
	urlLower := strings.ToLower(ref.URL)
	for _, pat := range expPatterns {
		if strings.Contains(urlLower, pat) {
			return true
		}
	}
	return false
}

// ── Version-range and product filtering ──────────────────────────────────────
//
// NVD's cpeName queries return version-agnostic matches (an OpenSSH 10.2
// query returns CVEs fixed decades ago). The pipeline below tightens that:
//
//  1. A CVE is dropped only when every cpeMatch entry for the SAME product
//     that carries version bounds excludes the detected version.
//  2. When the same-product cpeMatch entries are unbounded wildcards — or
//     there is no same-product entry at all, as with keywordSearch results —
//     version phrases in the CVE description ("through 10.0", "before 9.6",
//     "10.3 and later", ...) are parsed as bounds and the CVE is dropped
//     only when every parsed bound excludes the detected version. Explicit
//     cpeMatch bounds always outrank description prose.
//  3. CVEs still not pinned fall through to a description-anchor heuristic
//     (the Python reference's _filter_cves_by_product): at least one product
//     anchor token must appear in the description.
//  4. The description-anchor heuristic never empties a non-empty result —
//     when it would drop everything, the CVEs that survived the version
//     filters are returned instead ("better too many than silently drop
//     valid CVEs").

// versionVerdict classifies how an NVD CVE's cpeMatch entries relate to the
// detected product version.
type versionVerdict int

const (
	verdictNoBounds versionVerdict = iota // no same-product cpeMatch carries version bounds
	verdictInBounds                       // some same-product bound includes the version
	verdictExcluded                       // every same-product bound excludes the version
)

// classifyVersion compares the detected version against every cpeMatch entry
// for the same product. When several bounded matches exist for the product
// (union-of-ranges semantics), any match that includes the version keeps the
// CVE.
func classifyVersion(cve nvdCVE, ctx cveQueryContext) versionVerdict {
	ver := versionForCompare(ctx.Version)
	if ver == "" {
		return verdictNoBounds
	}

	bounded := false
	for _, cfg := range cve.Configurations {
		for _, node := range cfg.Nodes {
			for _, m := range node.CPEMatch {
				if !isSameProduct(m.Criteria, ctx.CPEName, ctx.Product) {
					continue
				}
				if !hasVersionBounds(m) {
					continue
				}
				bounded = true
				if versionInBounds(ver, m) {
					return verdictInBounds
				}
			}
		}
	}
	if bounded {
		return verdictExcluded
	}
	return verdictNoBounds
}

// filterCVEItems parses NVD items into CVE results and filters them for a
// single port as described in the section comment above.
func filterCVEItems(items []nvdVulnItem, ctx cveQueryContext) []output.CVEResult {
	if len(items) == 0 {
		return nil
	}

	anchors := productAnchors(ctx.Product)

	// versionKept collects everything that survived both version filters
	// (cpeMatch bounds and description phrases); it is the fallback for
	// the anchor heuristic's never-empty guarantee.
	var kept, versionKept []output.CVEResult
	for _, item := range items {
		// Boundary validation: drop CVEs whose remotely-supplied ID does
		// not match the canonical CVE-YYYY-NNNN format (see
		// isValidCVEID). Malformed IDs must never reach nomi-sec URLs,
		// EPSS batches, or msfconsole/searchsploit arguments.
		if !isValidCVEID(item.CVE.ID) {
			continue
		}
		verdict := classifyVersion(item.CVE, ctx)
		if verdict == verdictExcluded {
			continue
		}
		cve := parseCVEItem(item)
		if verdict == verdictNoBounds && descriptionBoundsExclude(cve.Description, ctx.Version) {
			// cpeMatch could not decide (unbounded wildcard or no
			// same-product entry) and the description's version phrases
			// exclude our version. This is an evidence-based drop, so it
			// is not subject to the never-empty fallback below.
			continue
		}
		versionKept = append(versionKept, cve)
		// Version-pinned CVEs are kept as-is; the rest go through the
		// description-anchor heuristic.
		if verdict == verdictNoBounds && !mentionsAnchor(cve.Description, anchors) {
			continue
		}
		kept = append(kept, cve)
	}

	if len(kept) == 0 && len(versionKept) > 0 {
		// The description-anchor filter must never return an empty list.
		return versionKept
	}
	return kept
}

// fpStopwords mirrors the Python reference's _FP_STOPWORDS — words that
// appear in many product names but do not identify a specific one.
var fpStopwords = map[string]bool{
	"http": true, "server": true, "the": true, "and": true,
	"for": true, "service": true, "module": true, "version": true,
	"before": true, "after": true, "via": true,
}

// alphaTokens splits s into lowercase alphabetic tokens, mirroring the
// Python reference's re.split(r'[^a-zA-Z]+', product.lower()).
func alphaTokens(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return r < 'a' || r > 'z'
	})
}

// productAnchors extracts the top-2 longest distinctive tokens (>= 3 chars,
// not a stop-word) from a product name, mirroring the Python reference's
// _filter_cves_by_product. An empty result means the product name has no
// distinctive token and description filtering must be skipped.
func productAnchors(product string) []string {
	var tokens []string
	for _, t := range alphaTokens(product) {
		if len(t) >= 3 && !fpStopwords[t] {
			tokens = append(tokens, t)
		}
	}
	if len(tokens) == 0 {
		return nil
	}
	// Prefer longer tokens (more specific); stable so equal lengths keep
	// source order.
	sort.SliceStable(tokens, func(i, j int) bool {
		return len(tokens[i]) > len(tokens[j])
	})
	if len(tokens) > 2 {
		tokens = tokens[:2]
	}
	return tokens
}

// mentionsAnchor reports whether any product anchor token appears in the
// description (case-insensitive). With no anchors there is nothing
// distinctive to require, so everything matches.
func mentionsAnchor(description string, anchors []string) bool {
	if len(anchors) == 0 {
		return true
	}
	descLower := strings.ToLower(description)
	for _, a := range anchors {
		if strings.Contains(descLower, a) {
			return true
		}
	}
	return false
}

// ── Description version-phrase heuristic ─────────────────────────────────────
//
// When NVD's cpeMatch data cannot decide (unbounded wildcard for the same
// product, or no same-product entry at all — the norm for keywordSearch
// results), CVE descriptions often still pin the affected range in prose:
// "OpenSSH through 10.0", "versions before 9.6", "9.6p1 and earlier",
// "10.3 and later". The helpers below parse those phrases into end and
// start bounds, strictly — a bound is only accepted from an explicit
// phrase plus a version-like token, and bare four-digit years are
// rejected so dates never become bounds.

// descBound is one version bound parsed from CVE description prose.
// End bounds cap the affected range from above ("through v" admits up to
// and including v, "before v" strictly below); start bounds cap it from
// below ("v and later" admits v and everything above).
type descBound struct {
	version   string
	exclusive bool // end bound: "before v" admits strictly below v; "through v" admits up to and including v
	start     bool // start bound: "v and later" admits v and everything above
}

// admits reports whether version falls inside the bound.
func (b descBound) admits(version string) bool {
	c := compareVersions(version, b.version)
	if b.start {
		return c >= 0
	}
	if b.exclusive {
		return c < 0
	}
	return c <= 0
}

// descBoundPhrase is a leading phrase that introduces a version end bound.
type descBoundPhrase struct {
	words     []string
	exclusive bool
}

// descBoundPhrases lists the phrases that introduce a version end bound in
// NVD description prose. Matching is effectively case-insensitive: tokens
// are lowercased before matching. "up to and including v" is covered by
// the {"and", "including"} entry.
var descBoundPhrases = []descBoundPhrase{
	{words: []string{"before"}, exclusive: true},
	{words: []string{"prior", "to"}, exclusive: true},
	{words: []string{"earlier", "than"}, exclusive: true},
	{words: []string{"through"}, exclusive: false},
	{words: []string{"up", "to"}, exclusive: false},
	{words: []string{"and", "including"}, exclusive: false},
}

// descriptionBoundsExclude reports whether the detected version falls
// outside every bound parsed from a CVE description — above every end
// bound ("through 10.0") or below every start bound ("10.3 and later").
// The heuristic only drops a CVE when the description carries at least
// one explicit bound and none of them admits the detected version; with
// no parsed bounds the CVE is kept and the rest of the pipeline decides.
func descriptionBoundsExclude(description, version string) bool {
	ver := versionForCompare(version)
	if ver == "" {
		return false
	}
	bounds := parseDescriptionBounds(description)
	if len(bounds) == 0 {
		return false
	}
	for _, b := range bounds {
		if b.admits(ver) {
			return false
		}
	}
	return true
}

// parseDescriptionBounds extracts version bounds from CVE description
// prose. Only strict phrase + version-like-token combinations are
// accepted, as described in the section comment above.
func parseDescriptionBounds(description string) []descBound {
	tokens := tokenizeDescription(description)

	var bounds []descBound
	for i := 0; i < len(tokens); i++ {
		// "<v> and earlier" — end bound; the version precedes the phrase.
		if isVersionLike(tokens[i]) && i+2 < len(tokens) &&
			tokens[i+1] == "and" && tokens[i+2] == "earlier" {
			bounds = append(bounds, descBound{version: tokens[i]})
			i += 2
			continue
		}

		// "<v> and later" / "<v> and newer" — start bound; the version
		// precedes the phrase ("affects 10.3 and later").
		if isVersionLike(tokens[i]) && i+2 < len(tokens) &&
			tokens[i+1] == "and" && (tokens[i+2] == "later" || tokens[i+2] == "newer") {
			bounds = append(bounds, descBound{version: tokens[i], start: true})
			i += 2
			continue
		}

		// "<phrase> <v>" — the version follows the phrase.
		p, words, ok := matchDescBoundPhrase(tokens, i)
		if !ok {
			continue
		}
		if i+words < len(tokens) && isVersionLike(tokens[i+words]) {
			bounds = append(bounds, descBound{version: tokens[i+words], exclusive: p.exclusive})
		}
		i += words - 1
	}
	return bounds
}

// matchDescBoundPhrase reports whether tokens[i:] starts with a known
// version-bound phrase, returning the phrase and its word count.
func matchDescBoundPhrase(tokens []string, i int) (descBoundPhrase, int, bool) {
	for _, p := range descBoundPhrases {
		if i+len(p.words) > len(tokens) {
			continue
		}
		match := true
		for j, w := range p.words {
			if tokens[i+j] != w {
				match = false
				break
			}
		}
		if match {
			return p, len(p.words), true
		}
	}
	return descBoundPhrase{}, 0, false
}

// tokenizeDescription lowercases a description and splits it into
// whitespace-separated tokens with surrounding sentence punctuation
// stripped, so phrase and version matching is not thrown off by
// punctuation-glued words ("(through", "10.0,").
func tokenizeDescription(description string) []string {
	fields := strings.Fields(strings.ToLower(description))
	tokens := make([]string, 0, len(fields))
	for _, f := range fields {
		tok := strings.Trim(f, ".,;:()\"'")
		if tok != "" {
			tokens = append(tokens, tok)
		}
	}
	return tokens
}

// isVersionLike reports whether a description token looks like a software
// version: it must start with a digit, contain only digits, letters, and
// dots, and end with a letter or digit (e.g. "10.0", "9.6p1", "2.3.4",
// "2ubuntu3.8"). Bare four-digit years ("2008") are rejected so dates
// never become bounds.
func isVersionLike(tok string) bool {
	if len(tok) == 0 || !isDigit(tok[0]) {
		return false
	}
	digits := 0
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		switch {
		case isDigit(c):
			digits++
		case (c >= 'a' && c <= 'z') || c == '.':
			// allowed
		default:
			return false
		}
	}
	// Must end with a letter or digit, not a trailing dot.
	if tok[len(tok)-1] == '.' {
		return false
	}
	// Reject bare four-digit years: "August 2008" must never bound.
	if len(tok) == 4 && digits == 4 {
		return false
	}
	return true
}

func isDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

// cpeProduct extracts the product component from a CPE 2.3 formatted string
// (cpe:2.3:<type>:<vendor>:<product>:<version>:...). CPE 2.3 only — for a
// CPE 2.2 URI (cpe:/<type>:<vendor>:<product>:<version>) the same index
// yields the version, not the product, so callers must normalize 2.2
// first (see normalizeCPE).
func cpeProduct(cpe string) string {
	parts := strings.Split(cpe, ":")
	if len(parts) < 5 {
		return ""
	}
	return strings.ToLower(parts[4])
}

// isSameProduct reports whether a cpeMatch criteria entry refers to the
// product being queried — matching the product component of the query CPE
// or an alpha token of the detected product name.
func isSameProduct(criteria, queryCPE, productName string) bool {
	matchProduct := cpeProduct(criteria)
	if matchProduct == "" {
		return false
	}
	if matchProduct == cpeProduct(queryCPE) {
		return true
	}
	for _, tok := range alphaTokens(productName) {
		if len(tok) >= 3 && tok == matchProduct {
			return true
		}
	}
	return false
}

// hasVersionBounds reports whether a cpeMatch entry carries any version
// bound at all.
func hasVersionBounds(m nvdCPEMatch) bool {
	return m.VersionStartIncluding != "" || m.VersionStartExcluding != "" ||
		m.VersionEndIncluding != "" || m.VersionEndExcluding != ""
}

// versionInBounds reports whether the detected version falls within a
// cpeMatch entry's version bounds. Missing bounds impose no constraint.
func versionInBounds(version string, m nvdCPEMatch) bool {
	if m.VersionStartIncluding != "" && compareVersions(version, m.VersionStartIncluding) < 0 {
		return false
	}
	if m.VersionStartExcluding != "" && compareVersions(version, m.VersionStartExcluding) <= 0 {
		return false
	}
	if m.VersionEndIncluding != "" && compareVersions(version, m.VersionEndIncluding) > 0 {
		return false
	}
	if m.VersionEndExcluding != "" && compareVersions(version, m.VersionEndExcluding) >= 0 {
		return false
	}
	return true
}

// versionForCompare reduces a detected version string (e.g. "10.2p1 Debian")
// to the token compared against NVD version bounds, matching how buildCPE
// extracts the version component of a CPE.
func versionForCompare(version string) string {
	ver := strings.TrimSpace(version)
	if ver == "" {
		return ""
	}
	ver = strings.SplitN(ver, " ", 2)[0]
	ver = strings.SplitN(ver, "-", 2)[0]
	return ver
}

// compareVersions compares two version strings numerically, segment by
// segment ('.'-separated). Within a segment the leading numeric value is
// compared by value and any non-numeric suffix (the "p1" in "10.2p1", the
// "ubuntu3" in "2ubuntu3") sorts as lower precedence than the bare number:
// 10.2p1 < 10.2 and 2ubuntu3 < 2 < 3. Returns -1, 0, or 1.
func compareVersions(a, b string) int {
	if a == b {
		return 0
	}
	as := strings.Split(a, ".")
	bs := strings.Split(b, ".")
	n := len(as)
	if len(bs) > n {
		n = len(bs)
	}
	for i := 0; i < n; i++ {
		av, bv := "", ""
		if i < len(as) {
			av = as[i]
		}
		if i < len(bs) {
			bv = bs[i]
		}
		if c := compareVersionSegment(av, bv); c != 0 {
			return c
		}
	}
	return 0
}

// compareVersionSegment compares a single '.'-separated version segment. A
// missing segment ("10" vs "10.0") compares as equal to "0". When the
// leading numbers are equal, a bare number outranks one with a suffix
// (6 > 6p1); suffixes sharing the same alphabetic prefix compare their
// trailing digit runs numerically (p10 > p2), anything else
// lexicographically.
func compareVersionSegment(a, b string) int {
	an, asuf := splitVersionSegment(a)
	bn, bsuf := splitVersionSegment(b)
	if an != bn {
		if an < bn {
			return -1
		}
		return 1
	}
	switch {
	case asuf == bsuf:
		return 0
	case asuf == "":
		return 1
	case bsuf == "":
		return -1
	}
	if c := compareSuffixDigits(asuf, bsuf); c != 0 {
		return c
	}
	return strings.Compare(asuf, bsuf)
}

// compareSuffixDigits numerically compares the trailing digit runs of two
// version suffixes when their non-digit prefixes match, so "p10" sorts
// above "p2". Returns 0 when the comparison does not apply.
func compareSuffixDigits(a, b string) int {
	ap, an, aok := splitSuffixDigits(a)
	bp, bn, bok := splitSuffixDigits(b)
	if !aok || !bok || ap != bp {
		return 0
	}
	switch {
	case an < bn:
		return -1
	case an > bn:
		return 1
	}
	return 0
}

// splitSuffixDigits splits a version suffix into its non-digit prefix and
// trailing digit run ("p10" → "p", 10). ok is false when the suffix does
// not end in digits.
func splitSuffixDigits(s string) (string, int, bool) {
	i := len(s)
	for i > 0 && isDigit(s[i-1]) {
		i--
	}
	if i == len(s) {
		return "", 0, false
	}
	n, err := strconv.Atoi(s[i:])
	if err != nil {
		return "", 0, false
	}
	return s[:i], n, true
}

// splitVersionSegment splits a version segment into its leading numeric
// value and the remaining (lowercased) suffix.
func splitVersionSegment(seg string) (int, string) {
	i := 0
	for i < len(seg) && seg[i] >= '0' && seg[i] <= '9' {
		i++
	}
	n, err := strconv.Atoi(seg[:i])
	if err != nil {
		n = 0
	}
	return n, strings.ToLower(seg[i:])
}
