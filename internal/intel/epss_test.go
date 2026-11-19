package intel

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/therealshammz/reconx/internal/output"
)

func TestEnrichWithEPSSBatchingAndExploitFlag(t *testing.T) {
	var batches [][]string
	var limits []string
	var cveParamCounts []int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("method = %s, want GET", r.Method)
		}

		// The FIRST EPSS API only honors ONE cve parameter — the batch
		// must arrive comma-joined in a single param.
		q := r.URL.Query()
		cveParams := q["cve"]
		cveParamCounts = append(cveParamCounts, len(cveParams))

		var batch []string
		if len(cveParams) > 0 {
			batch = strings.Split(cveParams[0], ",")
		}
		batches = append(batches, batch)
		limits = append(limits, q.Get("limit"))

		data := make([]epssEntry, 0, len(batch))
		for _, cve := range batch {
			epss := "0.01000"
			switch {
			case strings.HasSuffix(cve, "0001"):
				epss = "0.95000"
			case strings.HasSuffix(cve, "0002"):
				epss = "0.40000" // exactly at the 0.40 threshold
			case strings.HasSuffix(cve, "0003"):
				epss = "0.39999" // just below the threshold
			}
			data = append(data, epssEntry{CVE: cve, EPSS: epss, Percentile: "0.93421"})
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(epssResponse{Status: "OK", Data: data}); err != nil {
			t.Errorf("encode EPSS response: %v", err)
		}
	}))
	t.Cleanup(srv.Close)

	orig := epssBaseURL
	epssBaseURL = srv.URL
	t.Cleanup(func() { epssBaseURL = orig })

	// 35 CVEs must be split into two batches (30 + 5).
	cves := make([]output.CVEResult, 35)
	for i := range cves {
		cves[i] = output.CVEResult{ID: fmt.Sprintf("CVE-2024-%04d", i+1)}
	}

	if err := EnrichWithEPSS(cves, false); err != nil {
		t.Fatalf("EnrichWithEPSS: %v", err)
	}

	// Every request must carry exactly one comma-joined cve param.
	for i, n := range cveParamCounts {
		if n != 1 {
			t.Errorf("request %d: got %d cve query params, want exactly 1", i, n)
		}
	}

	if len(batches) != 2 {
		t.Fatalf("expected 2 EPSS batches, got %d", len(batches))
	}

	// Batches must preserve request order.
	wantFirst := make([]string, epssBatchSize)
	for i := range wantFirst {
		wantFirst[i] = fmt.Sprintf("CVE-2024-%04d", i+1)
	}
	if strings.Join(batches[0], ",") != strings.Join(wantFirst, ",") {
		t.Errorf("first batch = %v, want %v", batches[0], wantFirst)
	}
	wantSecond := make([]string, 5)
	for i := range wantSecond {
		wantSecond[i] = fmt.Sprintf("CVE-2024-%04d", epssBatchSize+i+1)
	}
	if strings.Join(batches[1], ",") != strings.Join(wantSecond, ",") {
		t.Errorf("second batch = %v, want %v", batches[1], wantSecond)
	}

	// The limit param must mirror the batch size (Python reference sends
	// limit with every request).
	if len(limits) != 2 || limits[0] != strconv.Itoa(epssBatchSize) || limits[1] != "5" {
		t.Errorf("limit params = %v, want [%s 5]", limits, strconv.Itoa(epssBatchSize))
	}

	if cves[0].EPSSScore != 0.95 {
		t.Errorf("CVE-2024-0001 epss_score = %f, want 0.95", cves[0].EPSSScore)
	}
	if cves[0].EPSSPct != 93 {
		t.Errorf("CVE-2024-0001 epss_pct = %d, want 93", cves[0].EPSSPct)
	}
	if !cves[0].HasExploit {
		t.Error("epss 0.95 should set HasExploit")
	}
	if !cves[1].HasExploit {
		t.Error("epss 0.40 (at the threshold) should set HasExploit")
	}
	if cves[2].HasExploit {
		t.Error("epss 0.39999 should not set HasExploit")
	}
	if cves[3].HasExploit {
		t.Error("epss 0.01 should not set HasExploit")
	}
	if cves[3].EPSSScore != 0.01 {
		t.Errorf("CVE-2024-0004 epss_score = %f, want 0.01", cves[3].EPSSScore)
	}
}

func TestQueryEPSSBatchSingleCommaJoinedParam(t *testing.T) {
	var rawQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawQuery = r.URL.RawQuery
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(epssResponse{Status: "OK"}); err != nil {
			t.Errorf("encode EPSS response: %v", err)
		}
	}))
	t.Cleanup(srv.Close)

	orig := epssBaseURL
	epssBaseURL = srv.URL
	t.Cleanup(func() { epssBaseURL = orig })

	batch := []string{"CVE-2023-51767", "CVE-2008-3844", "CVE-2026-35385"}
	if _, err := queryEPSSBatch(http.DefaultClient, batch); err != nil {
		t.Fatalf("queryEPSSBatch: %v", err)
	}

	// Exactly one cve param, comma-joined in request order, plus limit.
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		t.Fatalf("parse query %q: %v", rawQuery, err)
	}
	if got := values["cve"]; len(got) != 1 || got[0] != strings.Join(batch, ",") {
		t.Errorf("cve param = %v, want exactly one: %q", got, strings.Join(batch, ","))
	}
	if got := values.Get("limit"); got != "3" {
		t.Errorf("limit param = %q, want 3", got)
	}
}

func TestParseEPSSIntClamp(t *testing.T) {
	tests := []struct {
		in   string
		want int
	}{
		{"0.0", 0},
		{"0.93421", 93},
		{"1.0", 100},
		{"0.99999", 99},
		{"150.0", 100}, // out-of-range remote float clamps to 100
		{"-3", 0},      // negative clamps to 0
		{"", 0},
		{"garbage", 0},
	}
	for _, tt := range tests {
		if got := parseEPSSInt(tt.in); got != tt.want {
			t.Errorf("parseEPSSInt(%q) = %d, want %d", tt.in, got, tt.want)
		}
	}
}

// TestQueryEPSSBatchLimitsJSONBody verifies the decoder cap: a >5 MB body
// that would be valid JSON when read to completion must fail to decode
// instead of being buffered whole.
func TestQueryEPSSBatchLimitsJSONBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		body := `{"status":"OK","data":[],"pad":"` + strings.Repeat("A", 6<<20) + `"}`
		w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)

	orig := epssBaseURL
	epssBaseURL = srv.URL
	t.Cleanup(func() { epssBaseURL = orig })

	entries, err := queryEPSSBatch(http.DefaultClient, []string{"CVE-2024-0001"})
	if err == nil {
		t.Fatal("expected a decode error for an oversized (>5 MB) EPSS body, got nil")
	}
	if entries != nil {
		t.Errorf("expected no entries, got %v", entries)
	}
}
