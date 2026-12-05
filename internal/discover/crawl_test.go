package discover

import (
	"context"
	"strings"
	"testing"

	"github.com/mohaxad/hasr/internal/model"
)

func bankWorld() *world {
	bankOrg := []string{"Example Bank"}
	return &world{
		dns: map[string]DNS{
			"bank.example":            {A: []string{"192.0.2.1"}},
			"www.bank.example":        {A: []string{"192.0.2.2"}},
			"online-bank.example":     {A: []string{"192.0.2.3"}},
			"pay.online-bank.example": {A: []string{"192.0.2.4"}},
			"legacy.bank.example":     {A: []string{"192.0.2.9"}},
			// old.bank.example: does not resolve
		},
		apex: map[string]DNS{
			"bank.example": {MX: []string{"mx.mailhost.net"}, NS: []string{"ns1.dnsprov.net"}, TXT: []string{"v=spf1 include:_spf.mailhost.net -all"}},
		},
		certs: map[string][]model.Certificate{
			"bank.example":            {cert("a1", bankOrg, "bank.example", "www.bank.example")},
			"www.bank.example":        {cert("a2", bankOrg, "www.bank.example", "online-bank.example")},
			"pay.online-bank.example": {cert("a3", nil, "pay.online-bank.example")},
			"legacy.bank.example":     {cert("a4", nil, "legacy.bank.example")},
		},
		http: map[string]HTTPResult{
			"www.bank.example": {Redirects: []string{"partner.example"}, CSP: []string{"cdn.tenant.azurewebsites.net"}},
		},
		sources: map[string]map[string][]Lead{
			"fake-ct": {
				"bank.example":        {{Name: "www.bank.example", Via: model.ViaCT}, {Name: "old.bank.example", Via: model.ViaCT}, {Name: "legacy.bank.example", Via: model.ViaCT}},
				"online-bank.example": {{Name: "pay.online-bank.example", Via: model.ViaCT}},
			},
			"fake-history": {
				"bank.example": {
					{Name: "old.bank.example", IP: "203.0.113.9", Via: model.ViaHistoricalDNS},     // outside owned ranges
					{Name: "legacy.bank.example", IP: "198.51.100.7", Via: model.ViaHistoricalDNS}, // inside --cidr
				},
			},
			"broken": {},
		},
	}
}

// TestCrawl runs the loop against a fake world and checks every scope
// outcome of plan §5.1/§5.3 plus coverage recording.
func TestCrawl(t *testing.T) {
	w := bankWorld()
	w.certs["198.51.100.7"] = nil
	r := Run(context.Background(), Config{Seeds: []string{"bank.example"}, CIDRs: []string{"198.51.100.0/24"}, Depth: 3}, w.deps())

	want := map[string]model.ScopeState{
		"apex:bank.example":                 model.InScope,
		"host:www.bank.example":             model.InScope,
		"apex:online-bank.example":          model.InScope, // signal 1: same organisation as the seed's certificate
		"host:pay.online-bank.example":      model.InScope,
		"host:mx.mailhost.net":              model.ThirdParty,
		"host:_spf.mailhost.net":            model.ThirdParty,
		"host:ns1.dnsprov.net":              model.ThirdParty,
		"host:partner.example":              model.Candidate,
		"host:cdn.tenant.azurewebsites.net": model.ThirdParty,
		"ip:203.0.113.9":                    model.Candidate,
	}
	for id, st := range want {
		n := node(r, id)
		if n == nil {
			t.Errorf("missing node %s", id)
			continue
		}
		if n.State != st {
			t.Errorf("%s: state %s, want %s (reason %s)", id, n.State, st, n.Reason)
		}
	}
	if n := node(r, "apex:online-bank.example"); n != nil && n.Reason != "scope-same-org" {
		t.Errorf("online-bank.example accepted for %q", n.Reason)
	}
	if n := node(r, "host:old.bank.example"); n == nil || n.Resolves == nil || *n.Resolves || n.Reason != "scope-retired" {
		t.Errorf("old.bank.example should be marked retired: %+v", n)
	}

	// Never probe candidates or third parties.
	for _, h := range []string{"partner.example", "mx.mailhost.net", "cdn.tenant.azurewebsites.net"} {
		if w.wasProbed(h) {
			t.Errorf("probed out-of-scope host %s", h)
		}
	}
	for _, p := range w.probed {
		if strings.HasSuffix(p, "@203.0.113.9") {
			t.Errorf("probed old IP outside owned ranges: %s", p)
		}
	}

	// Old IP inside an owned range is probed with the old name as SNI.
	var hist *model.Endpoint
	for i, e := range r.Endpoints {
		if e.HistoricalIP {
			hist = &r.Endpoints[i]
		}
	}
	if hist == nil || hist.Host != "legacy.bank.example" || hist.IP != "198.51.100.7" || hist.Location != "legacy.bank.example:443@198.51.100.7" {
		t.Errorf("historical endpoint: %+v", hist)
	}

	// Discovered-via path goes back to the seed.
	for _, e := range r.Endpoints {
		if e.Host == "pay.online-bank.example" && (len(e.DiscoveredVia) < 3 || e.DiscoveredVia[0] != "bank.example") {
			t.Errorf("pay path: %v", e.DiscoveredVia)
		}
	}

	// A failing source is recorded and does not stop the crawl.
	for _, s := range r.Sources {
		if s.Name == "broken" && (s.Failed != 2 || s.Answered != 0) {
			t.Errorf("broken source status: %+v", s)
		}
		if s.Name == "fake-ct" && s.Answered != 2 {
			t.Errorf("fake-ct should answer for both apexes: %+v", s)
		}
	}
}

func TestCrawlLimits(t *testing.T) {
	w := bankWorld()
	r := Run(context.Background(), Config{Seeds: []string{"bank.example"}, Depth: 1}, w.deps())
	if n := node(r, "host:online-bank.example"); n == nil || n.State != model.Candidate || n.Reason != "scope-candidate-depth" {
		t.Errorf("online-bank.example beyond depth 1 should be a candidate: %+v", n)
	}
	if w.wasProbed("online-bank.example") {
		t.Error("probed beyond depth")
	}

	w = bankWorld()
	r = Run(context.Background(), Config{Seeds: []string{"bank.example"}, MaxHosts: 1}, w.deps())
	in := 0
	for _, n := range r.Graph.Nodes {
		if n.Type == model.NodeHost && n.State == model.InScope && n.Reason != "scope-seed" {
			in++
		}
	}
	if in != 1 {
		t.Errorf("max-hosts 1: %d non-seed hosts in scope", in)
	}
}
