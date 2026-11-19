# AGENTS.md

ReconX — network recon + CVE intel + exploit staging + reporting. Go v2.0, single static binary, stdlib-only by design (adding a dependency is a deliberate PR-level decision).

**History:** this was two trees — a Go rewrite and a Python v1. They were merged: all of Python v1's missing features were ported to Go, the Python tree was deleted, and academic docs (`ieee_paper.tex/.pdf`, `research_paper.*`, `references.bib`) were moved to `~/Documents/reconx-academic/`. The prebuilt Python binary (reconx/dist/reconx, v1.0.7) was deleted with the tree.

## Test box

`192.168.0.14` (user-authorized, on `192.168.0.77`'s subnet via wlp0s20f3). Known services: `22/tcp` OpenSSH 10.2p1 Ubuntu (good CVE-enrichment test target — 28 CVEs after filtering), `53/domain` Unbound, `80/http` OpenResty "Default Site", `443/https` OpenResty — TLS handshake fails without SNI (curl gets 000; SSL audit writes `{"port": 443}` with empty fields — a non-finding, not a crash).

Verified unprivileged workflow (~30 s, no sudo needed — the user grants permission for specific commands instead of sudo; ask with the exact command when root is genuinely required for `-sS`/`-O`/UDP):

```bash
make build
./dist/reconx --target 192.168.0.14 --ports top100 --profile quick --modules all --no-cve --output json,csv,html --outdir /tmp/rx
# CVE mode adds ~30-60s (network-bound); --exploit additionally hits exploit-db, GitHub, msfconsole — keep off in tests/CI
./dist/reconx-gui --no-browser --port 8493 /tmp/rx/report.json   # curl http://127.0.0.1:8493/api/report
```

## Commands

Module path `github.com/therealshammz/reconx` (now at repo root — `go` commands work from root).

```bash
go test ./...                                       # config ~100%, intel ~30%, reporter ~40%, scanner/cmd 0%
go test ./internal/intel -run TestFilterCVEItems -v # focused run
make build / make gui / make all / make smoke        # smoke scans 127.0.0.1 -> /tmp/reconx-smoke
gofmt -l . && go vet ./...                          # both must be clean before any commit
```

CI (`.github/workflows/ci.yml`): `go mod verify`, `go test ./... -race`, `go vet`, Windows/Linux cross-compile. Go 1.25.0 required.

## Architecture notes

- **Stdlib only.** Capability via `os/exec`: `nmap` (portscan errors without it), `ping`, `smbclient`, `snmpwalk`, `whois`, `ssh-keyscan`; `searchsploit`/`msfconsole` only for `--exploit`. Reports (JSON/CSV/HTML/PDF) generated in-process — the PDF is a **hand-rolled PDF 1.4 writer** (internal/reporter/pdf.go): object graph + xref + Helvetica AFM width table + sanitize/escape pipeline for attacker-controlled text. Keep its structural validator tests (`validatePDFStructure`) green when touching it.
- Adding a recon module needs three coordinated edits: `internal/scanner` implementation, `config.AllModules()` (13 modules), and the `runModules` switch in `cmd/reconx/main.go`. Missing one silently skips the module.
- `internal/output/types.go` is the shared schema (intel, reporters, GUI) — change it first.
- Phase 3 pipeline (cmd/reconx/main.go `runCVEIntelligence`): EnrichWithCVEs → EnrichWithEPSS → EnrichWithNomiSec → CalculateRisk. The enrich funcs take `[]output.CVEResult` by value, so CVEs are copied out and written back by recorded `cveRef{i,j,k}` indices — the lockstep assert must stay.
- CVE accuracy pipeline (internal/intel/cve.go): CVE-ID validation at parse boundary (`isValidCVEID`), NVD cpeMatch version-range filtering, description version-phrase bounds (end AND start), keywordSearch fallback on versionless-CPE 404 (no retry on deterministic 4xx), CVSS v2/v3 severity fallbacks. Severity strings are **title case** ("Critical"/"High"…) — anything counting them must normalize case (the PDF had a shipped bug from this once).
- NVD pacing: ~700ms/port, 250ms with `NVD_API_KEY`; 429 → 10s × 2 retries. EPSS batches of 30 with comma-joined `cve` param (the API ignores repeated params). nomi-sec dedupes unique IDs.
- Non-root runs silently downgrade `-sS` → `-sT` (internal/scanner/portscan.go) — results differ from sudo runs.
- `--threads` validated ≥1 post-parse; remote response bodies are LimitReader-capped (5MB JSON, 20MB raw exploits); CVE IDs are interpreter-safe before msfconsole `-x` composition.
- **Version:** `var version` in both cmd mains; Makefile ldflags `-X main.version` works. Keep the two literals in sync (one source of truth is still an open nic).
- GUI: `cmd/reconx-gui/index.html` is `go:embed`ded — rebuild after edits. `/api/reports` scans CWD-relative dirs. `gui/frontend/src/` is an empty leftover.

## Verified gotchas

- **PDF text extraction:** `pdftotext` without `-layout` puts labels and values on separate lines — use `-layout` when diffing report counts, or use the pure-Go `pdfStreamStrings` extractor in reporter_test.go.
- **NVD cpeMatch is often unbounded** (e.g. `openssh:*` for CVEs with real version ranges) — that's why the description-phrase heuristic exists. CVE-2008-3844 survives filtering due to NVD data quality; acceptable.
- **EPSS URL:** single comma-joined `cve` param, or the API silently returns only the last CVE. Pinned by `TestEnrichWithEPSSBatchingAndExploitFlag`.
- **nomi-sec:** always fetch even when `HasExploit` is already true from NVD reference tags — `poc_repos` is independent data. Pinned by `TestEnrichWithNomiSecFetchesAllCVEs`.

## Repo hygiene

- **Release flow:** `make cross` → tag `vX.Y.Z` → push tag → `gh release create vX.Y.Z dist/reconx-linux dist/reconx-gui-linux dist/reconx.exe dist/reconx-gui.exe` (attach the `-linux` artifacts without the suffix — README's download URL expects `reconx`). Tag version must match the `var version` literals in both cmd mains.
- `.gitignore` uses **anchored** `/output/` so it doesn't swallow `internal/output/` (the shared types package) — keep the leading slash.

- `.gitignore` covers `output*/`, `dist/`, `*.pdf`, `*.csv`, venvs. **Never stage scan output or staged exploits** — `output/exploits/` can contain downloaded third-party PoC repos; never execute anything staged there.
- READMEs previously claimed 15 modules and Go 1.23 — code truth is 13 modules, Go 1.25. Trust `go.mod` and `config.AllModules()`.
- Authorized testing only, per README and LICENSE (MIT).
