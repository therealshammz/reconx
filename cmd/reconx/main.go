package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/therealshammz/reconx/internal/config"
	"github.com/therealshammz/reconx/internal/intel"
	"github.com/therealshammz/reconx/internal/output"
	"github.com/therealshammz/reconx/internal/reporter"
	"github.com/therealshammz/reconx/internal/scanner"
)

// version is a var (not a const) so the Makefile's
// -ldflags "-X main.version=..." injection works.
var version = "2.0.0"

func main() {
	target := flag.String("target", "", "Target IP, hostname, range, or CIDR")
	targetShort := flag.String("t", "", "Target (short)")
	ports := flag.String("ports", "top1000", "Port range: top100, top1000, full, custom")
	portsShort := flag.String("p", "top1000", "Ports (short)")
	portRange := flag.String("port-range", "", "Custom port range when --ports=custom")
	profile := flag.String("profile", "full", "Scan profile: quick, stealth, aggressive, full")
	modules := flag.String("modules", "all", "Comma-separated modules")
	outputFormats := flag.String("output", "pdf,json", "Output formats: pdf,json,csv,html")
	outputShort := flag.String("o", "pdf,json", "Output (short)")
	outDir := flag.String("outdir", "./output", "Output directory")
	exploit := flag.Bool("exploit", false, "Enable exploit staging")
	exploitShort := flag.Bool("e", false, "Exploit staging (short)")
	noCVE := flag.Bool("no-cve", false, "Skip CVE enrichment")
	apiKey := flag.String("api-key", "", "NVD API key")
	threads := flag.Int("threads", 10, "Parallel threads")
	verbose := flag.Bool("verbose", false, "Verbose output")
	verboseShort := flag.Bool("v", false, "Verbose (short)")
	showVersion := flag.Bool("version", false, "Show version")

	flag.Parse()

	t := *target
	if t == "" {
		t = *targetShort
	}
	p := *ports
	if p == "top1000" && *portsShort != "top1000" {
		p = *portsShort
	}
	o := *outputFormats
	if o == "pdf,json" && *outputShort != "pdf,json" {
		o = *outputShort
	}
	e := *exploit || *exploitShort
	v := *verbose || *verboseShort

	if *showVersion {
		fmt.Printf("reconx v%s\n", version)
		os.Exit(0)
	}

	if t == "" {
		fmt.Fprintf(os.Stderr, "Error: --target is required\n")
		flag.Usage()
		os.Exit(1)
	}

	if *threads < 1 {
		fmt.Fprintf(os.Stderr, "Error: --threads must be >= 1\n")
		flag.Usage()
		os.Exit(1)
	}

	printBanner()

	cfg := config.DefaultConfig()
	cfg.Target = t
	cfg.Ports = p
	cfg.PortRange = *portRange
	cfg.Profile = *profile
	cfg.Modules = config.ResolveModules(*modules)
	cfg.Output = parseOutputFormats(o)
	cfg.OutDir = *outDir
	cfg.Exploit = e
	cfg.NoCVE = *noCVE
	cfg.APIKey = *apiKey
	cfg.Threads = *threads
	cfg.Verbose = v

	printConfig(cfg)

	startTime := time.Now()

	if err := os.MkdirAll(cfg.OutDir, 0755); err != nil {
		fmt.Fprintf(os.Stderr, "Error creating output directory: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("\n━━━ Phase 1: Host Discovery & Port Scan ━━━")
	hosts, err := scanner.DiscoverHosts(cfg.Target, cfg.Profile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Discovery error: %v\n", err)
		os.Exit(1)
	}
	if len(hosts) == 0 {
		fmt.Println("No live hosts found.")
		os.Exit(0)
	}

	portArgs := config.PortArgs(cfg.Ports, cfg.PortRange)
	scanResults, err := scanner.RunPortscan(hosts, portArgs, cfg.Profile, cfg.Verbose)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Portscan error: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("\n━━━ Phase 2: Deep Recon Modules ━━━")
	runModules(cfg, scanResults)

	if !cfg.NoCVE {
		fmt.Println("\n━━━ Phase 3: CVE Intelligence ━━━")
		runCVEIntelligence(scanResults, cfg)
	}

	if cfg.Exploit {
		fmt.Println("\n━━━ Phase 4: Exploit Staging ━━━")
		exploitDir := filepath.Join(cfg.OutDir, "exploits")
		os.MkdirAll(exploitDir, 0755)
		intel.StageExploits(scanResults, exploitDir, cfg.Verbose)
	}

	fmt.Println("\n━━━ Phase 5: Generating Reports ━━━")
	elapsed := time.Since(startTime).Seconds()
	meta := output.ScanMeta{
		Target:         cfg.Target,
		Profile:        cfg.Profile,
		Ports:          cfg.Ports,
		Modules:        cfg.Modules,
		ElapsedSeconds: elapsed,
		ToolVersion:    version,
		GeneratedAt:    time.Now(),
	}

	for _, format := range cfg.Output {
		switch format {
		case "json":
			if err := reporter.ExportJSON(scanResults, meta, cfg.OutDir); err != nil {
				fmt.Fprintf(os.Stderr, "  [json] error: %v\n", err)
			}
		case "csv":
			if err := reporter.ExportCSV(scanResults, cfg.OutDir); err != nil {
				fmt.Fprintf(os.Stderr, "  [csv] error: %v\n", err)
			}
		case "html":
			if err := reporter.ExportHTML(scanResults, meta, cfg.OutDir); err != nil {
				fmt.Fprintf(os.Stderr, "  [html] error: %v\n", err)
			}
		case "pdf":
			if err := reporter.ExportPDF(scanResults, meta, cfg.OutDir); err != nil {
				fmt.Fprintf(os.Stderr, "  [pdf] error: %v\n", err)
			}
		default:
			fmt.Fprintf(os.Stderr, "  [warn] unknown output format: %s\n", format)
		}
	}

	printSummary(scanResults, elapsed)
}

// runCVEIntelligence runs the full CVE intelligence pipeline in the same
// order as the Python reference: NVD lookup, EPSS scoring, nomi-sec PoC
// enrichment, then risk calculation.
func runCVEIntelligence(scanResults []output.ScanResult, cfg *config.Config) {
	if err := intel.EnrichWithCVEs(scanResults, cfg.APIKey, cfg.Verbose); err != nil {
		fmt.Fprintf(os.Stderr, "  [cve] enrichment error: %v\n", err)
	}

	// Collect every CVE across hosts and ports for batch enrichment.
	// EnrichWithEPSS and EnrichWithNomiSec take a []output.CVEResult, so
	// the CVEs are copied out here and the enriched values are written
	// back afterwards — otherwise EPSS scores and PoC repos would be lost.
	// The copies share backing arrays with the scan results (PoCRepos is
	// nil at copy time), so the enriched values must be written back
	// explicitly, by recorded position.
	type cveRef struct{ i, j, k int }

	var allCVEs []output.CVEResult
	var refs []cveRef
	for i := range scanResults {
		for j := range scanResults[i].Ports {
			for k := range scanResults[i].Ports[j].CVEs {
				allCVEs = append(allCVEs, scanResults[i].Ports[j].CVEs[k])
				refs = append(refs, cveRef{i, j, k})
			}
		}
	}

	if len(allCVEs) > 0 {
		if err := intel.EnrichWithEPSS(allCVEs, cfg.Verbose); err != nil {
			fmt.Fprintf(os.Stderr, "  [epss] enrichment error: %v\n", err)
		}
		if err := intel.EnrichWithNomiSec(allCVEs, cfg.Verbose); err != nil {
			fmt.Fprintf(os.Stderr, "  [nomisec] enrichment error: %v\n", err)
		}

		// Write the enriched CVEs back so EPSS scores and PoC repos
		// stick. refs and allCVEs are appended in lockstep above; the
		// guard makes a silent partial write-back impossible.
		if len(refs) != len(allCVEs) {
			panic(fmt.Sprintf("cve write-back: %d refs recorded for %d CVEs", len(refs), len(allCVEs)))
		}
		for n, ref := range refs {
			scanResults[ref.i].Ports[ref.j].CVEs[ref.k] = allCVEs[n]
		}
	}

	if err := intel.CalculateRisk(scanResults, cfg.Verbose); err != nil {
		fmt.Fprintf(os.Stderr, "  [risk] calculation error: %v\n", err)
	}
}

func printBanner() {
	fmt.Print(`
╔══════════════════════════════════════════════════════════════════╗
║                                                                  ║
║   ██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗██╗  ██╗           ║
║   ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║╚██╗██╔╝           ║
║   ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║ ╚███╔╝            ║
║   ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║ ██╔██╗            ║
║   ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║██╔╝ ██╗           ║
║   ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝╚═╝  ╚═╝           ║
║                                                                  ║
║                Reconnaissance • Exploitation • CVE Intel         ║
║                          v` + version + `                                    ║
╚══════════════════════════════════════════════════════════════════╝
`)
}

func printConfig(cfg *config.Config) {
	fmt.Println("\n═══════════════════════════════════════════════════════════════════")
	fmt.Println("  SCAN CONFIGURATION")
	fmt.Println("═══════════════════════════════════════════════════════════════════")
	fmt.Printf("  Target:       %s\n", cfg.Target)
	fmt.Printf("  Port Range:   %s", cfg.Ports)
	if cfg.PortRange != "" {
		fmt.Printf(" (%s)", cfg.PortRange)
	}
	fmt.Println()
	fmt.Printf("  Profile:      %s\n", cfg.Profile)
	fmt.Printf("  Modules:      %s\n", strings.Join(cfg.Modules, ", "))
	fmt.Printf("  Output:       %s\n", strings.Join(cfg.Output, ", "))
	fmt.Printf("  Output Dir:   %s\n", cfg.OutDir)
	fmt.Printf("  Exploit Mode: %v\n", cfg.Exploit)
	fmt.Printf("  CVE Intel:    %v\n", !cfg.NoCVE)
	fmt.Printf("  Threads:      %d\n", cfg.Threads)
	fmt.Printf("  Verbose:      %v\n", cfg.Verbose)
	fmt.Println("═══════════════════════════════════════════════════════════════════")
}

func runModules(cfg *config.Config, scanResults []output.ScanResult) {
	moduleSet := make(map[string]bool)
	for _, m := range cfg.Modules {
		moduleSet[strings.ToLower(m)] = true
	}
	hasAll := moduleSet["all"]

	type moduleJob struct {
		name string
		fn   func() error
	}

	var jobs []moduleJob

	if hasAll || moduleSet["dns"] {
		jobs = append(jobs, moduleJob{"dns", func() error {
			fmt.Printf("  [dns]    enumerating %s...\n", cfg.Target)
			return scanner.RunDNSEnum(cfg.Target, scanResults, cfg.Verbose)
		}})
	}
	if hasAll || moduleSet["http"] {
		jobs = append(jobs, moduleJob{"http", func() error {
			return scanner.RunHTTPProbe(scanResults, cfg.Verbose)
		}})
	}
	if hasAll || moduleSet["ssl"] {
		jobs = append(jobs, moduleJob{"ssl", func() error {
			return scanner.RunSSLAudit(scanResults, cfg.Verbose)
		}})
	}
	if hasAll || moduleSet["whois"] {
		jobs = append(jobs, moduleJob{"whois", func() error {
			return scanner.RunWHOISASN(cfg.Target, scanResults, cfg.Verbose)
		}})
	}
	if hasAll || moduleSet["smb"] {
		jobs = append(jobs, moduleJob{"smb", func() error {
			return scanner.RunSMBEnum(scanResults, cfg.Verbose)
		}})
	}
	if hasAll || moduleSet["ssh"] {
		jobs = append(jobs, moduleJob{"ssh", func() error {
			return scanner.RunSSHEnum(scanResults, cfg.Verbose)
		}})
	}
	if hasAll || moduleSet["ftp"] {
		jobs = append(jobs, moduleJob{"ftp", func() error {
			return scanner.RunFTPEnum(scanResults, cfg.Verbose)
		}})
	}
	if hasAll || moduleSet["mysql"] {
		jobs = append(jobs, moduleJob{"mysql", func() error {
			return scanner.RunMySQLEnum(scanResults, cfg.Verbose)
		}})
	}
	if hasAll || moduleSet["redis"] {
		jobs = append(jobs, moduleJob{"redis", func() error {
			return scanner.RunRedisEnum(scanResults, cfg.Verbose)
		}})
	}
	if hasAll || moduleSet["mongodb"] {
		jobs = append(jobs, moduleJob{"mongodb", func() error {
			return scanner.RunMongoEnum(scanResults, cfg.Verbose)
		}})
	}
	if hasAll || moduleSet["ldap"] {
		jobs = append(jobs, moduleJob{"ldap", func() error {
			return scanner.RunLDAPEnum(scanResults, cfg.Verbose)
		}})
	}
	if hasAll || moduleSet["rdp"] {
		jobs = append(jobs, moduleJob{"rdp", func() error {
			return scanner.RunRDPEnum(scanResults, cfg.Verbose)
		}})
	}
	if hasAll || moduleSet["snmp"] {
		jobs = append(jobs, moduleJob{"snmp", func() error {
			return scanner.RunSNMPEnum(scanResults, cfg.Verbose)
		}})
	}

	sem := make(chan struct{}, cfg.Threads)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var errs []string

	for _, job := range jobs {
		wg.Add(1)
		go func(j moduleJob) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if err := j.fn(); err != nil {
				mu.Lock()
				errs = append(errs, fmt.Sprintf("[%s] %v", j.name, err))
				mu.Unlock()
			}
		}(job)
	}
	wg.Wait()

	for _, e := range errs {
		fmt.Fprintf(os.Stderr, "  [!] module error: %s\n", e)
	}
}

func printSummary(scanResults []output.ScanResult, elapsed float64) {
	totalPorts := 0
	totalCVEs := 0
	critical := 0
	high := 0

	for _, host := range scanResults {
		for _, port := range host.Ports {
			totalPorts++
			for _, cve := range port.CVEs {
				totalCVEs++
				switch strings.ToUpper(cve.Severity) {
				case "CRITICAL":
					critical++
				case "HIGH":
					high++
				}
			}
		}
	}

	fmt.Println("\n═══════════════════════════════════════════════════════════════════")
	fmt.Println("  SCAN SUMMARY")
	fmt.Println("═══════════════════════════════════════════════════════════════════")
	fmt.Printf("  Hosts Scanned:    %d\n", len(scanResults))
	fmt.Printf("  Open Ports:       %d\n", totalPorts)
	fmt.Printf("  CVEs Identified:  %d\n", totalCVEs)
	fmt.Printf("  Critical:         %d\n", critical)
	fmt.Printf("  High:             %d\n", high)
	fmt.Printf("  Time Elapsed:     %.1fs\n", elapsed)
	fmt.Println("═══════════════════════════════════════════════════════════════════")
}

func parseOutputFormats(s string) []string {
	if s == "" {
		return nil
	}
	formats := []string{}
	current := ""
	for _, ch := range s {
		if ch == ',' {
			trimmed := strings.TrimSpace(current)
			if trimmed != "" {
				formats = append(formats, trimmed)
			}
			current = ""
		} else {
			current += string(ch)
		}
	}
	trimmed := strings.TrimSpace(current)
	if trimmed != "" {
		formats = append(formats, trimmed)
	}
	return formats
}
