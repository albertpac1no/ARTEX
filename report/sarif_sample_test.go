package report

import (
	"os"
	"testing"
)

// TestWriteSARIFSample writes the SARIF sample used by the Python schema
// validation test (scripts/test_validate_sarif.py). It only runs when
// ARTEX_SARIF_SAMPLE_OUT names the output file.
func TestWriteSARIFSample(t *testing.T) {
	out := os.Getenv("ARTEX_SARIF_SAMPLE_OUT")
	if out == "" {
		t.Skip("ARTEX_SARIF_SAMPLE_OUT not set")
	}
	b, err := SARIF(sarifInput(), "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, b, 0o644); err != nil {
		t.Fatal(err)
	}
}
