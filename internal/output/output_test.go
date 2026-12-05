package output

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/xuri/excelize/v2"

	"github.com/mohaxad/hasr/internal/model"
)

var update = flag.Bool("update", false, "rewrite golden files")

// fixture is a real run against alshehri.dev (the owner's own domain), depth 1.
func fixture(t *testing.T) *model.Inventory {
	t.Helper()
	b, err := os.ReadFile("../../testdata/output/inventory.json")
	if err != nil {
		t.Fatal(err)
	}
	var inv model.Inventory
	if err := json.Unmarshal(b, &inv); err != nil {
		t.Fatal(err)
	}
	return &inv
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	p := filepath.Join("../../testdata/output", name)
	if *update {
		if err := os.WriteFile(p, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s differs from golden (run: go test ./internal/output -update)", name)
	}
}

func TestGoldenReportAndCBOM(t *testing.T) {
	dir := t.TempDir()
	if err := WriteAll(dir, fixture(t)); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"inventory.json", "graph.json", "inventory.cbom.json", "inventory.xlsx", "report.html"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("missing %s", f)
		}
	}
	rep, _ := os.ReadFile(filepath.Join(dir, "report.html"))
	cb, _ := os.ReadFile(filepath.Join(dir, "inventory.cbom.json"))
	golden(t, "report.golden.html", rep)
	golden(t, "inventory.cbom.golden.json", cb)

	// Plan §12.1 / §13: wording that must be there, wording that must not.
	s := string(rep)
	for _, want := range []string{"External cryptographic exposure (partial inventory)", "What was NOT examined", "no external requests"} {
		if !strings.Contains(s, want) {
			t.Errorf("report lacks %q", want)
		}
	}
	for _, bad := range []string{"SAMA-compliant", "quantum-safe", "complete inventory", "src=\"http", "href=\"http", "@import", "<link "} {
		if strings.Contains(s, bad) {
			t.Errorf("report contains forbidden %q", bad)
		}
	}
}

func TestReportEscapes(t *testing.T) {
	inv := fixture(t)
	inv.Seeds = []string{`<script>alert(1)</script>.example`}
	inv.Graph.Nodes[0].Name = `"><img src=x onerror=alert(1)>`
	p := filepath.Join(t.TempDir(), "r.html")
	if err := WriteReport(p, inv); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	if bytes.Contains(b, []byte("<script>alert")) || bytes.Contains(b, []byte("<img src=x")) {
		t.Error("untrusted text reached the report unescaped")
	}
}

func TestCBOMValidatesAgainstSchema16(t *testing.T) {
	dir := t.TempDir()
	if err := WriteCBOM(filepath.Join(dir, "c.json"), fixture(t)); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "c.json"))
	c := jsonschema.NewCompiler()
	for _, f := range []string{"bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"} {
		sb, err := os.ReadFile("../../testdata/cbom/" + f)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(sb))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.AddResource("http://cyclonedx.org/schema/"+f, doc); err != nil {
			t.Fatal(err)
		}
	}
	sch, err := c.Compile("http://cyclonedx.org/schema/bom-1.6.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	if err := sch.Validate(inst); err != nil {
		t.Fatalf("CBOM is not valid CycloneDX 1.6:\n%v", err)
	}
	// The mapping in the model doc comment.
	for _, want := range []string{`"cryptographic-asset"`, `"assetType": "protocol"`, `"assetType": "certificate"`, `"assetType": "algorithm"`, `hasr:quantum-status`, `"dependsOn"`} {
		if !bytes.Contains(b, []byte(want)) {
			t.Errorf("CBOM lacks %s", want)
		}
	}
}

func cellOf(t *testing.T, f *excelize.File, sheet, header string, row int) string {
	t.Helper()
	rows, err := f.GetRows(sheet)
	if err != nil {
		t.Fatal(err)
	}
	for i, h := range rows[0] {
		if strings.HasPrefix(h, header+"\n") {
			if row < len(rows) && i < len(rows[row]) {
				return rows[row][i]
			}
			return ""
		}
	}
	t.Fatalf("no column %q in %s", header, sheet)
	return ""
}

func TestWorkbookSheetsAndMerge(t *testing.T) {
	inv := fixture(t)
	dir := t.TempDir()
	first := filepath.Join(dir, "a.xlsx")
	if err := WriteXLSX(first, inv, ""); err != nil {
		t.Fatal(err)
	}
	f, err := excelize.OpenFile(first)
	if err != nil {
		t.Fatal(err)
	}
	if got := len(f.GetSheetList()); got != 6 {
		t.Fatalf("want 6 sheets, got %v", f.GetSheetList())
	}
	for _, n := range f.GetSheetList() {
		v, _ := f.GetSheetView(n, 0)
		if v.RightToLeft == nil || !*v.RightToLeft {
			t.Errorf("sheet %s not right-to-left", n)
		}
	}
	rows, _ := f.GetRows(shInventory)
	if len(rows) != 1+len(inv.Endpoints) {
		t.Fatalf("inventory rows = %d", len(rows))
	}
	id0, id1 := rows[1][0], rows[2][0]
	if !strings.Contains(rows[0][3], "الموقع") {
		t.Errorf("header lacks Arabic: %q", rows[0][3])
	}

	// People type into the human columns, the manual sheet and the sign-off.
	set := func(sheet, header string, row int, v string) {
		rs, _ := f.GetRows(sheet)
		for i, h := range rs[0] {
			if strings.HasPrefix(h, header+"\n") {
				c, _ := excelize.CoordinatesToCellName(i+1, row+1)
				f.SetCellStr(sheet, c, v)
				return
			}
		}
		t.Fatalf("no column %s", header)
	}
	set(shInventory, "Business owner", 1, "Layla")
	set(shInventory, "Planned action", 1, "Ask Cloudflare for roadmap")
	set(shInventory, "Business owner", 2, "Omar")
	set(shManual, "Name", 1, "Payment HSM Riyadh")
	set(shManual, "Notes", 1, "Thales, firmware 12")
	f.SetCellStr(shCoverage, "B"+findRow(t, f, shCoverage, signoff[1]), "Fahad")
	prev := filepath.Join(dir, "prev.xlsx")
	if err := f.SaveAs(prev); err != nil {
		t.Fatal(err)
	}

	// Rescan: same endpoint 1, endpoint 2 has gone from the scan.
	inv2 := fixture(t)
	inv2.Endpoints = inv2.Endpoints[:1]
	second := filepath.Join(dir, "b.xlsx")
	if err := WriteXLSX(second, inv2, prev); err != nil {
		t.Fatal(err)
	}
	g, err := excelize.OpenFile(second)
	if err != nil {
		t.Fatal(err)
	}
	rows2, _ := g.GetRows(shInventory)
	if len(rows2) != 3 {
		t.Fatalf("want 1 live row + 1 orphan, got %d rows", len(rows2)-1)
	}
	if rows2[1][0] != id0 || cellOf(t, g, shInventory, "Business owner", 1) != "Layla" ||
		cellOf(t, g, shInventory, "Planned action", 1) != "Ask Cloudflare for roadmap" {
		t.Error("human columns lost for a surviving asset")
	}
	if rows2[2][0] != id1 || cellOf(t, g, shInventory, "Business owner", 2) != "Omar" || cellOf(t, g, shInventory, "Seen in last scan", 2) != "No / لا" {
		t.Error("asset missing from the rescan must keep its human data and be marked unseen")
	}
	if cellOf(t, g, shManual, "Name", 1) != "Payment HSM Riyadh" || cellOf(t, g, shManual, "Notes", 1) != "Thales, firmware 12" {
		t.Error("manual assets lost")
	}
	if v, _ := g.GetCellValue(shCoverage, "B"+findRow(t, g, shCoverage, signoff[1])); v != "Fahad" {
		t.Errorf("sign-off lost: %q", v)
	}
	// Scanner columns are rewritten, never copied: a stale value must not win.
	if cellOf(t, g, shInventory, "Location (host:port)", 1) != inv2.Endpoints[0].Location {
		t.Error("scanner column not refreshed")
	}
}

func findRow(t *testing.T, f *excelize.File, sheet, key string) string {
	t.Helper()
	rows, _ := f.GetRows(sheet)
	for i, r := range rows {
		if len(r) > 0 && r[0] == key {
			return itoa(i + 1)
		}
	}
	t.Fatalf("no row %q", key)
	return ""
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }
