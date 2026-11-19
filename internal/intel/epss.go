package intel

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/therealshammz/reconx/internal/output"
)

// epssBaseURL is a package-level var so tests can point the EPSS client at
// a local httptest server.
var epssBaseURL = "https://api.first.org/data/v1/epss"

const epssBatchSize = 30

type epssResponse struct {
	Status string      `json:"status"`
	Data   []epssEntry `json:"data"`
	Total  int         `json:"total"`
}

type epssEntry struct {
	CVE        string `json:"cve"`
	EPSS       string `json:"epss"`
	Percentile string `json:"percentile"`
	Date       string `json:"date"`
}

func EnrichWithEPSS(allCVEs []output.CVEResult, verbose bool) error {
	if len(allCVEs) == 0 {
		return nil
	}

	cveIDs := collectCVEIDs(allCVEs)
	if len(cveIDs) == 0 {
		return nil
	}

	client := &http.Client{Timeout: 15 * time.Second}

	epssData := make(map[string]epssEntry)

	for i := 0; i < len(cveIDs); i += epssBatchSize {
		end := i + epssBatchSize
		if end > len(cveIDs) {
			end = len(cveIDs)
		}
		batch := cveIDs[i:end]

		if verbose {
			fmt.Fprintf(os.Stderr, "[EPSS] querying batch %d/%d (%d CVEs)\n",
				(i/epssBatchSize)+1, int(math.Ceil(float64(len(cveIDs))/float64(epssBatchSize))), len(batch))
		}

		entries, err := queryEPSSBatch(client, batch)
		if err != nil {
			if verbose {
				fmt.Fprintf(os.Stderr, "[EPSS] batch query error: %v\n", err)
			}
			continue
		}

		for _, entry := range entries {
			epssData[entry.CVE] = entry
		}

		time.Sleep(200 * time.Millisecond)
	}

	applied := 0
	for i := range allCVEs {
		entry, ok := epssData[allCVEs[i].ID]
		if !ok {
			continue
		}

		epssScore := parseEPSSFloat(entry.EPSS)
		percentile := parseEPSSInt(entry.Percentile)

		allCVEs[i].EPSSScore = epssScore
		allCVEs[i].EPSSPct = percentile
		applied++

		if epssScore >= 0.40 && !allCVEs[i].HasExploit {
			allCVEs[i].HasExploit = true
		}
	}

	if verbose {
		fmt.Fprintf(os.Stderr, "[EPSS] enriched %d CVEs with EPSS data\n", applied)
	}

	return nil
}

func collectCVEIDs(cves []output.CVEResult) []string {
	seen := make(map[string]bool)
	var ids []string
	for _, c := range cves {
		if c.ID == "" || seen[c.ID] {
			continue
		}
		seen[c.ID] = true
		ids = append(ids, c.ID)
	}
	return ids
}

func queryEPSSBatch(client *http.Client, cves []string) ([]epssEntry, error) {
	req, err := http.NewRequest("GET", epssBaseURL, nil)
	if err != nil {
		return nil, fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("User-Agent", "reconx/2.0")
	req.Header.Set("Accept", "application/json")

	// The FIRST EPSS API only honors a single cve parameter — repeated
	// cve parameters are ignored except for the last one — so the batch
	// must be comma-joined (mirrors the Python reference's
	// params={"cve": ",".join(batch), "limit": BATCH}).
	q := req.URL.Query()
	q.Set("cve", strings.Join(cves, ","))
	q.Set("limit", strconv.Itoa(len(cves)))
	req.URL.RawQuery = q.Encode()

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("http request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusTooManyRequests {
		time.Sleep(2 * time.Second)
		return nil, fmt.Errorf("rate limited (429)")
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		return nil, fmt.Errorf("EPSS API returned %d: %s", resp.StatusCode, string(body))
	}

	var result epssResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJSONBodyBytes)).Decode(&result); err != nil {
		return nil, fmt.Errorf("decode EPSS response: %w", err)
	}

	return result.Data, nil
}

func parseEPSSFloat(s string) float64 {
	if s == "" {
		return 0
	}
	var v float64
	if _, err := fmt.Sscanf(s, "%f", &v); err != nil {
		return 0
	}
	return v
}

func parseEPSSInt(s string) int {
	if s == "" {
		return 0
	}
	var v float64
	if _, err := fmt.Sscanf(s, "%f", &v); err != nil {
		return 0
	}
	// The percentile is a remote-controlled float; clamp the derived
	// percentage to [0, 100] so garbage like "150.0" or "-3" cannot
	// produce out-of-range epss_pct values.
	pct := int(v * 100)
	if pct > 100 {
		return 100
	}
	if pct < 0 {
		return 0
	}
	return pct
}
