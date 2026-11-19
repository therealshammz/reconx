package reporter

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/therealshammz/reconx/internal/output"
)

func ExportJSON(scanResults []output.ScanResult, meta output.ScanMeta, outDir string) error {
	report := output.FullReport{
		Meta:  meta,
		Hosts: scanResults,
	}

	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return fmt.Errorf("json marshal: %w", err)
	}

	if err := os.MkdirAll(outDir, 0755); err != nil {
		return fmt.Errorf("create output dir: %w", err)
	}

	path := filepath.Join(outDir, "report.json")
	if err := os.WriteFile(path, data, 0644); err != nil {
		return fmt.Errorf("write json report: %w", err)
	}

	fmt.Printf("  [json] wrote %s (%d KB)\n", path, len(data)/1024)
	return nil
}
