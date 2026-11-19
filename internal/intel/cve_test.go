package intel

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/therealshammz/reconx/internal/output"
)

// stubNVD points the NVD client at a local httptest server and restores the
// real base URL when the test finishes.
func stubNVD(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(handler)
	orig := nvdBaseURL
	nvdBaseURL = srv.URL
	t.Cleanup(func() {
		nvdBaseURL = orig
		srv.Close()
	})
	return srv
}

// shortenNVDRetries shrinks the NVD retry backoffs so retry paths stay fast
// in tests.
func shortenNVDRetries(t *testing.T) {
	t.Helper()
	origGeneric := nvdGenericRetryDelay
	origRateLimit := nvdRateLimitDelay
	nvdGenericRetryDelay = time.Millisecond
	nvdRateLimitDelay = time.Millisecond
	t.Cleanup(func() {
		nvdGenericRetryDelay = origGeneric
		nvdRateLimitDelay = origRateLimit
	})
}

// nvdItem builds an NVD vulnerability item with an English description and
// a single OR node holding the given cpeMatch entries.
func nvdItem(id, desc string, cpeMatches ...nvdCPEMatch) nvdVulnItem {
	return nvdVulnItem{
		CVE: nvdCVE{
			ID:           id,
			Descriptions: []nvdDescription{{Lang: "en", Value: desc}},
			Configurations: []nvdConfiguration{{
				Nodes: []nvdNode{{Operator: "OR", CPEMatch: cpeMatches}},
			}},
		},
	}
}

func cveIDs(cves []output.CVEResult) []string {
	ids := make([]string, len(cves))
	for i, c := range cves {
		ids[i] = c.ID
	}
	return ids
}

// assertIDs fails the test unless cves contains exactly the wanted CVE IDs
// in order.
func assertIDs(t *testing.T, cves []output.CVEResult, want ...string) {
	t.Helper()
	got := cveIDs(cves)
	if len(got) != len(want) {
		t.Fatalf("got CVEs %v, want %v", got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("got CVEs %v, want %v", got, want)
		}
	}
}

func opensshCtx() cveQueryContext {
	return cveQueryContext{
		CPEName: "cpe:2.3:a:openbsd:openssh:10.2:*:*:*:*:*:*:*",
		Product: "OpenSSH",
		Version: "10.2p1",
	}
}

func TestCompareVersions(t *testing.T) {
	tests := []struct {
		a, b     string
		expected int
	}{
		{"10.2p1", "10.2p1", 0},
		{"10.2", "10.0", 1},
		{"9.6p1", "10.2p1", -1},
		{"10.2p1", "10.2", -1},   // suffixed segment sorts below the bare number
		{"10.2", "10.2p1", 1},    //
		{"2ubuntu3.8", "2", -1},  // distro revision < upstream release
		{"2ubuntu3.8", "3", -1},  //
		{"2ubuntu3.8", "1", 1},   //
		{"10.2p1", "10.2p2", -1}, // identical suffix prefixes compare digit runs
		{"1.0", "1.0.0", 0},      // missing trailing segments count as 0
		{"10.2p1", "10.11", -1},  // numeric comparison, not lexicographic: 2 < 11
		{"10.2p10", "10.2p2", 1}, // suffix digit runs compare numerically, not lexicographically
		{"10.2p2", "10.2p10", -1},
		{"9.6p10", "9.6p9", 1},
	}
	for _, tt := range tests {
		if got := compareVersions(tt.a, tt.b); got != tt.expected {
			t.Errorf("compareVersions(%q, %q) = %d, want %d", tt.a, tt.b, got, tt.expected)
		}
	}
}

func TestProductAnchors(t *testing.T) {
	tests := []struct {
		product  string
		expected []string
	}{
		{"OpenSSH", []string{"openssh"}},
		{"Apache httpd", []string{"apache", "httpd"}},
		{"ProFTPD ftp server", []string{"proftpd", "ftp"}},
		{"http server", nil}, // only stop-words — nothing to filter on
		{"ab cd", nil},       // tokens shorter than 3 chars are skipped
		{"", nil},
	}
	for _, tt := range tests {
		got := productAnchors(tt.product)
		if len(got) != len(tt.expected) {
			t.Errorf("productAnchors(%q) = %v, want %v", tt.product, got, tt.expected)
			continue
		}
		for i := range got {
			if got[i] != tt.expected[i] {
				t.Errorf("productAnchors(%q) = %v, want %v", tt.product, got, tt.expected)
				break
			}
		}
	}
}

func TestFilterCVEItems(t *testing.T) {
	ctx := opensshCtx()

	inRange := nvdItem("CVE-2024-1111",
		"OpenSSH does not properly handle SSH messages.",
		nvdCPEMatch{
			Vulnerable:            true,
			Criteria:              "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
			VersionStartIncluding: "10.0",
			VersionEndExcluding:   "11.0",
		})

	// Fixed in 10.0 — must not match a detected 10.2p1.
	endExcluded := nvdItem("CVE-2023-51767",
		"OpenSSH is vulnerable to the Terrapin attack.",
		nvdCPEMatch{
			Vulnerable:          true,
			Criteria:            "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
			VersionEndExcluding: "10.0",
		})

	// Only affects 10.3 and later — must not match a detected 10.2p1.
	startExcluded := nvdItem("CVE-2020-2222",
		"OpenSSH integer overflow.",
		nvdCPEMatch{
			Vulnerable:            true,
			Criteria:              "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
			VersionStartIncluding: "10.3",
		})

	// Same-product cpeMatch without bounds.
	noBounds := nvdItem("CVE-2019-3333",
		"A flaw was found in the OpenSSH client.",
		nvdCPEMatch{
			Vulnerable: true,
			Criteria:   "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
		})

	// Bounds for a different product must be ignored, and the description
	// does not mention OpenSSH at all.
	otherProduct := nvdItem("CVE-2008-3844",
		"Red Hat Enterprise Linux package signing keys were leaked.",
		nvdCPEMatch{
			Vulnerable:          true,
			Criteria:            "cpe:2.3:o:redhat:enterprise_linux:5:*:*:*:*:*:*:*",
			VersionEndIncluding: "5",
		})

	t.Run("in-range kept, out-of-range dropped", func(t *testing.T) {
		got := filterCVEItems([]nvdVulnItem{inRange, endExcluded, startExcluded}, ctx)
		assertIDs(t, got, "CVE-2024-1111")
	})

	t.Run("all out-of-range drops everything", func(t *testing.T) {
		got := filterCVEItems([]nvdVulnItem{endExcluded, startExcluded}, ctx)
		if len(got) != 0 {
			t.Errorf("expected empty result, got %v", cveIDs(got))
		}
	})

	t.Run("union of ranges keeps CVE when any range matches", func(t *testing.T) {
		multiRange := nvdItem("CVE-2021-5555",
			"OpenSSH dual-range vulnerability.",
			nvdCPEMatch{
				Vulnerable:            true,
				Criteria:              "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
				VersionStartIncluding: "4.0",
				VersionEndExcluding:   "4.4",
			},
			nvdCPEMatch{
				Vulnerable:            true,
				Criteria:              "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
				VersionStartIncluding: "9.0",
				VersionEndExcluding:   "11.0",
			})
		got := filterCVEItems([]nvdVulnItem{multiRange}, ctx)
		assertIDs(t, got, "CVE-2021-5555")
	})

	t.Run("no-bounds falls back to description filter", func(t *testing.T) {
		got := filterCVEItems([]nvdVulnItem{noBounds, otherProduct}, ctx)
		assertIDs(t, got, "CVE-2019-3333")
	})

	t.Run("description filter never empties the result", func(t *testing.T) {
		got := filterCVEItems([]nvdVulnItem{otherProduct}, ctx)
		assertIDs(t, got, "CVE-2008-3844")
	})

	t.Run("in-range CVE kept without description match", func(t *testing.T) {
		inRangeNoMention := nvdItem("CVE-2024-4444",
			"An obscure description that names no product.",
			nvdCPEMatch{
				Vulnerable:            true,
				Criteria:              "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
				VersionStartIncluding: "10.0",
				VersionEndExcluding:   "11.0",
			})
		got := filterCVEItems([]nvdVulnItem{inRangeNoMention}, ctx)
		assertIDs(t, got, "CVE-2024-4444")
	})

	t.Run("no detected version keeps everything", func(t *testing.T) {
		noVersionCtx := cveQueryContext{
			CPEName: "cpe:2.3:a:openresty:openresty:*:*:*:*:*:*:*:*",
			Product: "OpenResty",
		}
		bounded := nvdItem("CVE-2023-51767", "OpenResty bundled OpenSSH is affected.",
			nvdCPEMatch{
				Vulnerable:          true,
				Criteria:            "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
				VersionEndExcluding: "10.0",
			})
		noBoundsItem := nvdItem("CVE-2019-3333", "OpenResty resolver issue.",
			nvdCPEMatch{
				Vulnerable: true,
				Criteria:   "cpe:2.3:a:openresty:openresty:*:*:*:*:*:*:*:*",
			})
		got := filterCVEItems([]nvdVulnItem{bounded, noBoundsItem}, noVersionCtx)
		assertIDs(t, got, "CVE-2023-51767", "CVE-2019-3333")
	})
}

func TestExtractCVSSV2Severity(t *testing.T) {
	tests := []struct {
		name         string
		score        float64
		baseSeverity string
		expected     string
	}{
		{"high from score", 7.5, "", "High"},
		{"high boundary", 7.0, "", "High"},
		{"medium from score", 5.0, "", "Medium"},
		{"medium boundary", 4.0, "", "Medium"},
		{"low from score", 1.2, "", "Low"},
		{"zero score is low", 0, "", "Low"},
		{"base severity preferred", 9.0, "HIGH", "High"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cve := output.CVEResult{}
			extractCVSS(&cve, &nvdMetrics{
				CVSSMetricV2: []nvdCVSSData{{CVSSData: &nvdCVSSDetails{
					BaseScore:    tt.score,
					BaseSeverity: tt.baseSeverity,
				}}},
			})
			if cve.Severity != tt.expected {
				t.Errorf("severity = %q, want %q", cve.Severity, tt.expected)
			}
			if cve.CVSSScore != tt.score {
				t.Errorf("score = %f, want %f", cve.CVSSScore, tt.score)
			}
		})
	}
}

func TestKeywordSearchFallbackOn404(t *testing.T) {
	shortenNVDRetries(t)

	var queries []url.Values
	stubNVD(t, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		queries = append(queries, q)
		if q.Get("cpeName") != "" {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		resp := nvdResponse{
			Vulnerabilities: []nvdVulnItem{{
				CVE: nvdCVE{
					ID:           "CVE-2024-9876",
					Descriptions: []nvdDescription{{Lang: "en", Value: "OpenResty Lua module allows remote code execution."}},
					Metrics: &nvdMetrics{
						CVSSMetricV31: []nvdCVSSData{{CVSSData: &nvdCVSSDetails{
							BaseScore:    9.8,
							BaseSeverity: "CRITICAL",
						}}},
					},
					Configurations: []nvdConfiguration{{
						Nodes: []nvdNode{{Operator: "OR", CPEMatch: []nvdCPEMatch{{
							Vulnerable: true,
							Criteria:   "cpe:2.3:a:openresty:openresty:*:*:*:*:*:*:*:*",
						}}}},
					}},
				},
			}},
		}
		if err := json.NewEncoder(w).Encode(resp); err != nil {
			t.Errorf("encode NVD response: %v", err)
		}
	})

	port := &output.PortResult{
		Port:    443,
		Service: "https",
		Product: "OpenResty",
		Version: "1.19.9.1 Linux",
	}

	if err := queryCVEsForPort(http.DefaultClient, port, "", 0, false); err != nil {
		t.Fatalf("queryCVEsForPort: %v", err)
	}

	// The cpeName query 404s — a deterministic 4xx returned immediately,
	// with no generic retry — then the keywordSearch fallback fires.
	if len(queries) != 2 {
		t.Fatalf("expected 2 NVD queries (cpeName + keywordSearch), got %d", len(queries))
	}
	if queries[0].Get("cpeName") == "" {
		t.Errorf("expected cpeName query first, got %+v", queries)
	}
	if got := queries[1].Get("keywordSearch"); got != "OpenResty 1.19.9.1" {
		t.Errorf("keywordSearch = %q, want %q", got, "OpenResty 1.19.9.1")
	}
	if got := queries[1].Get("resultsPerPage"); got != "15" {
		t.Errorf("resultsPerPage = %q, want 15", got)
	}

	// The fallback results are parsed and filtered (description mentions
	// the product anchor, cpeMatch has no bounds).
	assertIDs(t, port.CVEs, "CVE-2024-9876")
	if port.CVEs[0].CVSSScore != 9.8 {
		t.Errorf("CVSSScore = %f, want 9.8", port.CVEs[0].CVSSScore)
	}
	if port.CVEs[0].Severity != "Critical" {
		t.Errorf("Severity = %q, want Critical", port.CVEs[0].Severity)
	}
}

func TestFetchNVDRateLimitRetries(t *testing.T) {
	shortenNVDRetries(t)

	attempts := 0
	srv := stubNVD(t, func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts <= 2 {
			http.Error(w, "rate limited", http.StatusTooManyRequests)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		resp := nvdResponse{
			Vulnerabilities: []nvdVulnItem{
				nvdItem("CVE-2024-1111", "OpenSSH in-range example.",
					nvdCPEMatch{
						Vulnerable:            true,
						Criteria:              "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
						VersionStartIncluding: "10.0",
						VersionEndExcluding:   "11.0",
					}),
			},
		}
		if err := json.NewEncoder(w).Encode(resp); err != nil {
			t.Errorf("encode NVD response: %v", err)
		}
	})

	cves, err := fetchNVD(http.DefaultClient, srv.URL, "", opensshCtx())
	if err != nil {
		t.Fatalf("fetchNVD: %v", err)
	}
	if attempts != 3 {
		t.Errorf("expected 3 attempts (two 429s then success), got %d", attempts)
	}
	assertIDs(t, cves, "CVE-2024-1111")
}

func TestFetchNVDRateLimitGivesUpAfterTwoRetries(t *testing.T) {
	shortenNVDRetries(t)

	attempts := 0
	srv := stubNVD(t, func(w http.ResponseWriter, r *http.Request) {
		attempts++
		http.Error(w, "rate limited", http.StatusTooManyRequests)
	})

	cves, err := fetchNVD(http.DefaultClient, srv.URL, "", opensshCtx())
	if err == nil {
		t.Error("expected error after exhausting rate-limit retries")
	}
	if cves != nil {
		t.Errorf("expected no CVEs, got %v", cveIDs(cves))
	}
	if attempts != 3 {
		t.Errorf("expected 3 attempts (initial + 2 retries), got %d", attempts)
	}
}

func TestParseDescriptionBounds(t *testing.T) {
	tests := []struct {
		name     string
		desc     string
		expected []descBound
	}{
		{"through", "OpenSSH through 10.0 is affected.", []descBound{{version: "10.0"}}},
		{"up to", "affects versions up to 9.8", []descBound{{version: "9.8"}}},
		{"and including", "5.0 and including 5.2 are affected", []descBound{{version: "5.2"}}},
		{"up to and including", "versions up to and including 3.2.1", []descBound{{version: "3.2.1"}}},
		{"v and earlier", "9.6p1 and earlier versions", []descBound{{version: "9.6p1"}}},
		{"before", "versions before 10.3", []descBound{{version: "10.3", exclusive: true}}},
		{"prior to", "prior to 4.5", []descBound{{version: "4.5", exclusive: true}}},
		{"earlier than", "earlier than 2ubuntu3.8", []descBound{{version: "2ubuntu3.8", exclusive: true}}},
		{"case insensitive", "OpenSSH THROUGH 10.0", []descBound{{version: "10.0"}}},
		{"multiple phrases", "through 10.0, and before 9.6;", []descBound{{version: "10.0"}, {version: "9.6", exclusive: true}}},
		{"trailing period stripped", "affected through 10.0.", []descBound{{version: "10.0"}}},
		{"bare year rejected", "issues before 2008 were fixed", nil},
		{"year in prose", "a flaw found in August 2008 in OpenSSH", nil},
		{"no phrase", "in 4.5 and 5.0 packages", nil},
		{"phrase without version", "through careful review", nil},
		{"phrase at end without version", "versions before", nil},
		{"punctuation-glued token rejected", "before 9.6)p1 builds", nil},
		{"non-digit start rejected", "before v9.6 releases", nil},
		{"and later", "affects 10.3 and later", []descBound{{version: "10.3", start: true}}},
		{"and newer", "9.6 and newer versions", []descBound{{version: "9.6", start: true}}},
		{"and later without version", "patched and later", nil},
		{"bare year and later rejected", "2023 and later", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseDescriptionBounds(tt.desc)
			if len(got) != len(tt.expected) {
				t.Fatalf("parseDescriptionBounds(%q) = %+v, want %+v", tt.desc, got, tt.expected)
			}
			for i := range got {
				if got[i] != tt.expected[i] {
					t.Fatalf("parseDescriptionBounds(%q) = %+v, want %+v", tt.desc, got, tt.expected)
				}
			}
		})
	}
}

func TestFilterCVEItemsDescriptionBounds(t *testing.T) {
	ctx := opensshCtx() // OpenSSH 10.2p1

	// unbounded returns an item whose only cpeMatch is the same-product
	// wildcard NVD uses when it carries no version bounds — the live shape
	// observed for CVE-2023-51767 and CVE-2008-3844.
	unbounded := func(id, desc string) nvdVulnItem {
		return nvdItem(id, desc, nvdCPEMatch{
			Vulnerable: true,
			Criteria:   "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
		})
	}

	t.Run("through 10.0 drops our 10.2p1", func(t *testing.T) {
		got := filterCVEItems([]nvdVulnItem{
			unbounded("CVE-2023-51767", "OpenSSH through 10.0 is vulnerable to the Terrapin attack."),
		}, ctx)
		if len(got) != 0 {
			t.Errorf("expected CVE dropped, got %v", cveIDs(got))
		}
	})

	t.Run("before 10.3 keeps our 10.2p1", func(t *testing.T) {
		got := filterCVEItems([]nvdVulnItem{
			unbounded("CVE-2026-35385", "OpenSSH versions before 10.3 are affected."),
		}, ctx)
		assertIDs(t, got, "CVE-2026-35385")
	})

	t.Run("before 9.6 drops our 10.2p1", func(t *testing.T) {
		got := filterCVEItems([]nvdVulnItem{
			unbounded("CVE-2020-1111", "OpenSSH versions before 9.6 are affected."),
		}, ctx)
		if len(got) != 0 {
			t.Errorf("expected CVE dropped, got %v", cveIDs(got))
		}
	})

	t.Run("10.3 and later drops our 10.2p1", func(t *testing.T) {
		got := filterCVEItems([]nvdVulnItem{
			unbounded("CVE-2024-6666", "OpenSSH versions 10.3 and later are affected."),
		}, ctx)
		if len(got) != 0 {
			t.Errorf("expected CVE dropped, got %v", cveIDs(got))
		}
	})

	t.Run("10.3 and later keeps our 10.4", func(t *testing.T) {
		newerCtx := opensshCtx()
		newerCtx.Version = "10.4"
		got := filterCVEItems([]nvdVulnItem{
			unbounded("CVE-2024-7777", "OpenSSH versions 10.3 and later are affected."),
		}, newerCtx)
		assertIDs(t, got, "CVE-2024-7777")
	})

	t.Run("bare year in prose is not a bound", func(t *testing.T) {
		got := filterCVEItems([]nvdVulnItem{
			unbounded("CVE-2008-3844", "A flaw was found in OpenSSH in August 2008."),
		}, ctx)
		assertIDs(t, got, "CVE-2008-3844")
	})

	t.Run("prior to a bare year is not a bound", func(t *testing.T) {
		got := filterCVEItems([]nvdVulnItem{
			unbounded("CVE-2009-1111", "OpenSSH versions prior to 2008 are affected."),
		}, ctx)
		assertIDs(t, got, "CVE-2009-1111")
	})

	t.Run("version mentions without a phrase are not bounds", func(t *testing.T) {
		got := filterCVEItems([]nvdVulnItem{
			unbounded("CVE-2015-1111", "The issue exists in 4.5 and 5.0 packages of OpenSSH."),
		}, ctx)
		assertIDs(t, got, "CVE-2015-1111")
	})

	t.Run("inclusive bound admits equal version", func(t *testing.T) {
		equalCtx := opensshCtx()
		equalCtx.Version = "10.2"
		got := filterCVEItems([]nvdVulnItem{
			unbounded("CVE-2024-1111", "OpenSSH through 10.2 is affected."),
		}, equalCtx)
		assertIDs(t, got, "CVE-2024-1111")
	})

	t.Run("inclusive bound admits suffixed version", func(t *testing.T) {
		// Our comparator treats the "p1" suffix as lower precedence than
		// the bare number: compareVersions("10.2p1", "10.2") = -1 (also
		// asserted in TestCompareVersions). So an inclusive "through 10.2"
		// admits 10.2p1 (10.2p1 <= 10.2) and the CVE is kept. That is the
		// desired real-world semantics: OpenSSH 10.2p1 is the portable
		// release of 10.2, so it must fall inside "through 10.2".
		if c := compareVersions("10.2p1", "10.2"); c != -1 {
			t.Fatalf("compareVersions(\"10.2p1\", \"10.2\") = %d, want -1 (suffix sorts below the bare number)", c)
		}
		got := filterCVEItems([]nvdVulnItem{
			unbounded("CVE-2024-2222", "OpenSSH through 10.2 is affected."),
		}, ctx)
		assertIDs(t, got, "CVE-2024-2222")
	})

	t.Run("any admitting bound keeps the CVE", func(t *testing.T) {
		got := filterCVEItems([]nvdVulnItem{
			unbounded("CVE-2021-3333", "OpenSSH through 10.0 and before 11.0 are affected."),
		}, ctx)
		assertIDs(t, got, "CVE-2021-3333")
	})

	t.Run("mixed prose drops only when every bound excludes", func(t *testing.T) {
		// "in 2.3" is not a bound phrase, so only "through 10.0" parses —
		// and it excludes our 10.2p1.
		got := filterCVEItems([]nvdVulnItem{
			unbounded("CVE-2021-4444", "OpenSSH installations through 10.0 and in 2.3 are affected."),
		}, ctx)
		if len(got) != 0 {
			t.Errorf("expected CVE dropped, got %v", cveIDs(got))
		}
	})

	t.Run("bounded cpeMatch outranks description prose", func(t *testing.T) {
		bounded := nvdItem("CVE-2024-5555",
			"OpenSSH through 9.0 is affected.",
			nvdCPEMatch{
				Vulnerable:            true,
				Criteria:              "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
				VersionStartIncluding: "10.0",
				VersionEndExcluding:   "11.0",
			})
		got := filterCVEItems([]nvdVulnItem{bounded}, ctx)
		assertIDs(t, got, "CVE-2024-5555")
	})

	t.Run("description bounds also apply to keyword results", func(t *testing.T) {
		// keywordSearch results can carry no same-product cpeMatch at
		// all — the description-bound heuristic still drops them.
		noMatch := nvdItem("CVE-2023-51767", "OpenSSH through 10.0 is vulnerable to the Terrapin attack.")
		got := filterCVEItems([]nvdVulnItem{noMatch}, ctx)
		if len(got) != 0 {
			t.Errorf("expected CVE dropped, got %v", cveIDs(got))
		}
	})

	t.Run("description-bound drop is not resurrected by never-empty", func(t *testing.T) {
		// One CVE dropped by description bounds, one dropped by the anchor
		// heuristic: only the anchor-dropped CVE comes back via the
		// never-empty fallback. This mirrors the live port-22 expectation
		// (CVE-2023-51767 dropped, CVE-2008-3844 kept).
		boundsDropped := unbounded("CVE-2023-51767", "OpenSSH through 10.0 is affected.")
		anchorDropped := nvdItem("CVE-2008-3844",
			"Red Hat Enterprise Linux package signing keys were leaked.",
			nvdCPEMatch{
				Vulnerable:          true,
				Criteria:            "cpe:2.3:o:redhat:enterprise_linux:5:*:*:*:*:*:*:*",
				VersionEndIncluding: "5",
			})
		got := filterCVEItems([]nvdVulnItem{boundsDropped, anchorDropped}, ctx)
		assertIDs(t, got, "CVE-2008-3844")
	})
}

func TestIsValidCVEID(t *testing.T) {
	tests := []struct {
		id   string
		want bool
	}{
		{"CVE-2023-51767", true},
		{"CVE-1999-0001", true},
		{"CVE-2023-12345", true},  // sequences longer than 4 digits are valid
		{"cve-2023-1234", true},   // lowercase accepted
		{"CvE-2023-1234", true},   // mixed case accepted
		{"CVE-2023-12", false},    // sequence shorter than 4 digits
		{"CVE-2023-123", false},   // sequence shorter than 4 digits
		{"CVE-", false},           // no year or sequence — panicked pre-fix in fetchNomiSec
		{"CVE-2023-", false},      // no sequence
		{"CVE-23-1234", false},    // year must be 4 digits
		{"CVE-20233-1234", false}, // year must be exactly 4 digits
		{"X-12", false},           // not a CVE prefix
		{"GHSA-xxxx", false},
		{"", false},
		{"CVE 2023 1234", false},  // hyphens required
		{"CVE-2023-1234;", false}, // trailing junk
	}
	for _, tt := range tests {
		if got := isValidCVEID(tt.id); got != tt.want {
			t.Errorf("isValidCVEID(%q) = %v, want %v", tt.id, got, tt.want)
		}
	}
}

// TestFilterCVEItemsDropsMalformedCVEIDs pins the parse-boundary
// validation: every item has the same filter-passing shape, so only the
// ID format check can drop the malformed ones.
func TestFilterCVEItemsDropsMalformedCVEIDs(t *testing.T) {
	ctx := opensshCtx()

	item := func(id string) nvdVulnItem {
		return nvdItem(id, "OpenSSH client weakness.",
			nvdCPEMatch{
				Vulnerable: true,
				Criteria:   "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*",
			})
	}

	got := filterCVEItems([]nvdVulnItem{
		item("CVE-"), // panicked pre-fix in fetchNomiSec
		item("X-12"),
		item("cve-2023-1234"), // lowercase — accepted
		item("CVE-2023-12"),   // sequence < 4 digits
		item("CVE-2023-12345"),
	}, ctx)

	assertIDs(t, got, "cve-2023-1234", "CVE-2023-12345")
}

// TestFetchNVDLimitsJSONBody verifies the decoder cap: a >5 MB body that
// would be valid JSON when read to completion must fail to decode
// instead of being buffered whole.
func TestFetchNVDLimitsJSONBody(t *testing.T) {
	srv := stubNVD(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		body := `{"totalResults":0,"vulnerabilities":[],"pad":"` + strings.Repeat("A", 6<<20) + `"}`
		w.Write([]byte(body))
	})

	cves, err := fetchNVD(http.DefaultClient, srv.URL, "", opensshCtx())
	if err == nil {
		t.Fatal("expected a decode error for an oversized (>5 MB) NVD body, got nil")
	}
	if cves != nil {
		t.Errorf("expected no CVEs, got %v", cveIDs(cves))
	}
}

// TestFetchNVDDoesNotRetry4xx pins the deterministic-failure fast path:
// a 404 or 403 must be returned immediately, without the generic retry,
// so the keywordSearch fallback is not delayed by a backoff.
func TestFetchNVDDoesNotRetry4xx(t *testing.T) {
	shortenNVDRetries(t)

	for _, status := range []int{http.StatusNotFound, http.StatusForbidden} {
		t.Run(fmt.Sprintf("status_%d", status), func(t *testing.T) {
			attempts := 0
			srv := stubNVD(t, func(w http.ResponseWriter, r *http.Request) {
				attempts++
				http.Error(w, "nope", status)
			})

			cves, err := fetchNVD(http.DefaultClient, srv.URL, "", opensshCtx())
			if err == nil {
				t.Fatal("expected an error, got nil")
			}
			if cves != nil {
				t.Errorf("expected no CVEs, got %v", cveIDs(cves))
			}
			if attempts != 1 {
				t.Errorf("expected exactly 1 attempt for a deterministic %d, got %d", status, attempts)
			}
			if status == http.StatusNotFound && !errors.Is(err, errNVDNotFound) {
				t.Errorf("404 must be wrapped in errNVDNotFound, got %v", err)
			}
		})
	}
}

func TestExtractCVSSV3SeverityFallback(t *testing.T) {
	tests := []struct {
		name     string
		score    float64
		expected string
	}{
		{"critical boundary", 9.0, "Critical"},
		{"critical", 9.8, "Critical"},
		{"high boundary", 7.0, "High"},
		{"high", 8.1, "High"},
		{"medium boundary", 4.0, "Medium"},
		{"medium", 5.3, "Medium"},
		{"low", 3.9, "Low"},
		{"zero is low", 0, "Low"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, metric := range []string{"cvssMetricV31", "cvssMetricV30"} {
				cve := output.CVEResult{}
				details := &nvdCVSSDetails{BaseScore: tt.score}
				metrics := &nvdMetrics{}
				if metric == "cvssMetricV31" {
					metrics.CVSSMetricV31 = []nvdCVSSData{{CVSSData: details}}
				} else {
					metrics.CVSSMetricV30 = []nvdCVSSData{{CVSSData: details}}
				}
				extractCVSS(&cve, metrics)
				if cve.Severity != tt.expected {
					t.Errorf("%s: severity = %q, want %q", metric, cve.Severity, tt.expected)
				}
			}
		})
	}

	t.Run("base severity still preferred", func(t *testing.T) {
		cve := output.CVEResult{}
		extractCVSS(&cve, &nvdMetrics{
			CVSSMetricV31: []nvdCVSSData{{CVSSData: &nvdCVSSDetails{
				BaseScore:    9.8,
				BaseSeverity: "HIGH",
			}}},
		})
		if cve.Severity != "High" {
			t.Errorf("severity = %q, want High (baseSeverity outranks the derived label)", cve.Severity)
		}
	})
}
