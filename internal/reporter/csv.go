package reporter

import (
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/therealshammz/reconx/internal/output"
)

func ExportCSV(scanResults []output.ScanResult, outDir string) error {
	if err := os.MkdirAll(outDir, 0755); err != nil {
		return fmt.Errorf("create output dir: %w", err)
	}

	path := filepath.Join(outDir, "report.csv")
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create csv file: %w", err)
	}
	defer f.Close()

	w := csv.NewWriter(f)
	defer w.Flush()

	header := []string{
		"Host", "Port", "Service", "Product", "Version",
		"CVE_ID", "CVSS", "Severity", "VulnType", "HasExploit",
		"CISA_KEV", "EPSS", "Risk",
	}
	if err := w.Write(header); err != nil {
		return fmt.Errorf("write csv header: %w", err)
	}

	rowCount := 0
	for _, host := range scanResults {
		for _, port := range host.Ports {
			if len(port.CVEs) == 0 {
				row := []string{
					host.IP, strconv.Itoa(port.Port), port.Service,
					port.Product, port.Version,
					"", "", "", "",
					"false", "false", "", port.Risk,
				}
				if err := w.Write(row); err != nil {
					return fmt.Errorf("write csv row: %w", err)
				}
				rowCount++
				continue
			}

			for _, cve := range port.CVEs {
				row := []string{
					host.IP,
					strconv.Itoa(port.Port),
					port.Service,
					port.Product,
					port.Version,
					cve.ID,
					fmt.Sprintf("%.1f", cve.CVSSScore),
					cve.Severity,
					cve.VulnType,
					strconv.FormatBool(cve.HasExploit),
					strconv.FormatBool(cve.CISAKEV),
					fmt.Sprintf("%.2f", cve.EPSSScore),
					port.Risk,
				}
				if err := w.Write(row); err != nil {
					return fmt.Errorf("write csv row: %w", err)
				}
				rowCount++
			}
		}
	}

	fmt.Printf("  [csv]  wrote %s (%d rows)\n", path, rowCount)
	return nil
}
