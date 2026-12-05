package discover

import (
	"context"
	"os"
	"testing"

	"github.com/mohaxad/hasr/internal/model"
	"github.com/mohaxad/hasr/internal/probe"
)

// TestMultiTenantCDNCert: a bank host served with a shared CDN certificate
// (testdata/scope/multitenant-cdn.pem, 25 unrelated customer domains) must
// yield zero new in-scope domains, with or without the CDN address label.
func TestMultiTenantCDNCert(t *testing.T) {
	b, err := os.ReadFile("../../testdata/scope/multitenant-cdn.pem")
	if err != nil {
		t.Fatal(err)
	}
	c, err := probe.FromPEM(string(b))
	if err != nil {
		t.Fatal(err)
	}
	for _, cdnLabel := range []bool{true, false} {
		w := &world{
			dns:   map[string]DNS{"bank.example": {A: []string{"104.16.0.1"}}},
			certs: map[string][]model.Certificate{"bank.example": {c}},
			cdn:   map[string]string{},
		}
		if cdnLabel {
			w.cdn["104.16.0.1"] = "cloudflare"
		}
		r := Run(context.Background(), Config{Seeds: []string{"bank.example"}}, w.deps())
		for _, n := range r.Graph.Nodes {
			if n.Type == model.NodeApex && n.State == model.InScope && n.Name != "bank.example" {
				t.Errorf("cdn label %v: new in-scope apex %s (%s)", cdnLabel, n.Name, n.Reason)
			}
			if n.Type == model.NodeHost && n.Name != "bank.example" {
				t.Errorf("cdn label %v: SAN %s expanded from a shared certificate", cdnLabel, n.Name)
			}
		}
		if len(r.Endpoints) != 1 || r.Endpoints[0].TLS == nil {
			t.Fatalf("the in-scope host itself must still be probed: %+v", r.Endpoints)
		}
		if cdnLabel && r.Endpoints[0].TerminatedBy != "cloudflare" {
			t.Errorf("CDN should be logged as terminating third party, got %q", r.Endpoints[0].TerminatedBy)
		}
	}
}

func TestNormOrg(t *testing.T) {
	if normOrg("The Saudi National Bank, JSC") != normOrg("SAUDI NATIONAL BANK") {
		t.Error("legal suffix / case should not matter")
	}
	if normOrg("SNB-AS - The Saudi National Bank") != normOrg("Saudi National Bank") {
		t.Error("RIPEstat holder handle should be dropped")
	}
}
