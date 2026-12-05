package classify

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"testing"

	"github.com/mohaxad/hasr/internal/model"
)

var update = flag.Bool("update", false, "rewrite golden files")

// TestGolden classifies a fixed set of endpoints (one per rule path) and
// compares with testdata/classify/golden.json. Run with -update after an
// intended rules change, and review the diff.
func TestGolden(t *testing.T) {
	b, err := os.ReadFile("../../testdata/classify/input.json")
	if err != nil {
		t.Fatal(err)
	}
	var inv model.Inventory
	if err := json.Unmarshal(b, &inv); err != nil {
		t.Fatal(err)
	}
	Default().Classify(&inv)

	type row struct {
		ID         string            `json:"id"`
		Assessment *model.Assessment `json:"assessment"`
	}
	var got []row
	for _, e := range inv.Endpoints {
		got = append(got, row{e.ID, e.Assessment})
	}
	out, _ := json.MarshalIndent(got, "", "  ")
	out = append(out, '\n')

	const golden = "../../testdata/classify/golden.json"
	if *update {
		if err := os.WriteFile(golden, out, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, want) {
		t.Errorf("classification differs from %s; run go test ./internal/classify -update and review the diff\n%s", golden, out)
	}
	for code := range inv.Labels {
		if l := inv.Labels[code]; l.EN == "" || l.AR == "" {
			t.Errorf("label %q missing a language", code)
		}
	}
}
