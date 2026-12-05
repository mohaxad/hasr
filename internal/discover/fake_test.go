package discover

import (
	"context"
	"errors"
	"slices"
	"sync"

	"github.com/mohaxad/hasr/internal/model"
)

// world is a fake Internet for crawl tests.
type world struct {
	dns     map[string]DNS
	apex    map[string]DNS
	certs   map[string][]model.Certificate // keyed by SNI, or by IP when SNI is empty
	http    map[string]HTTPResult
	cdn     map[string]string // ip → provider
	sources map[string]map[string][]Lead

	mu     sync.Mutex
	probed []string // "sni@ip"
}

func (w *world) deps() Deps {
	d := Deps{
		Resolve: func(_ context.Context, h string) (DNS, error) { return w.dns[h], nil },
		ApexDNS: func(_ context.Context, a string) (DNS, error) { return w.apex[a], nil },
		Probe: func(_ context.Context, host, ip string, port int) (*model.TLSResult, []model.Certificate, error) {
			w.mu.Lock()
			w.probed = append(w.probed, host+"@"+ip)
			w.mu.Unlock()
			key := host
			if key == "" {
				key = ip
			}
			cs, ok := w.certs[key]
			if !ok {
				return nil, nil, errors.New("connection refused")
			}
			t := &model.TLSResult{Version: "tls13", Cipher: "TLS_AES_128_GCM_SHA256", KeyExchange: "X25519"}
			for _, c := range cs {
				t.Chain = append(t.Chain, c.ID)
			}
			return t, cs, nil
		},
		HTTP:    func(_ context.Context, h string) (HTTPResult, error) { return w.http[h], nil },
		LabelIP: func(ip string) (string, string) { return w.cdn[ip], map[bool]string{true: "cdn"}[w.cdn[ip] != ""] },
	}
	names := make([]string, 0, len(w.sources))
	for n := range w.sources {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, n := range names {
		byApex := w.sources[n]
		d.Sources = append(d.Sources, Source{Name: n, Kind: "passive", Query: func(_ context.Context, apex string) ([]Lead, []model.Certificate, error) {
			if n == "broken" {
				return nil, nil, errors.New("HTTP 502")
			}
			return slices.Clone(byApex[apex]), nil, nil
		}})
	}
	return d
}

func (w *world) wasProbed(sub string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return slices.ContainsFunc(w.probed, func(p string) bool { return p == sub || len(p) > len(sub) && p[:len(sub)+1] == sub+"@" })
}

func cert(id string, org []string, sans ...string) model.Certificate {
	return model.Certificate{ID: "cert:" + id, SHA256: id + "0000000000000000", SubjectCN: sans[0], SubjectOrg: org, SANs: sans,
		PublicKeyAlgorithm: "ECDSA", SignatureAlgorithm: "ECDSA-SHA256"}
}

func node(r Result, id string) *model.Node {
	for i := range r.Graph.Nodes {
		if r.Graph.Nodes[i].ID == id {
			return &r.Graph.Nodes[i]
		}
	}
	return nil
}
