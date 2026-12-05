package discover

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/cdncheck"
	"github.com/projectdiscovery/dnsx/libs/dnsx"
	"github.com/projectdiscovery/subfinder/v2/pkg/passive"
	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"
	"golang.org/x/time/rate"

	"github.com/mohaxad/hasr/internal/model"
	"github.com/mohaxad/hasr/internal/probe"
)

// SubfinderSources are the no-key subfinder sources on by default (plan
// §5.2). crtsh is left out because Hasr's own CT client queries crt.sh
// (crt.sh allows ~5 requests/min). rapiddns and sitedossier scrape HTML
// with unknown terms, so they stay off.
var SubfinderSources = []string{"anubis", "commoncrawl", "hackertarget", "hudsonrock", "scanmalware", "thc", "waybackarchive"}

// LiveOptions configures the real network dependencies.
type LiveOptions struct {
	Prober    *probe.Prober
	Timeout   time.Duration // per DNS/HTTP request
	UserAgent string
	Offline   bool   // no third-party lookups at all; only the targets are contacted
	OTXKey    string // optional AlienVault OTX key for historical DNS
	// Dialer, when set, makes the HTTP GET's connections (GuardDialer in
	// public-only mode). The prober takes the same dialer separately.
	Dialer *net.Dialer
}

// Live wires the ProjectDiscovery libraries and the HTTP sources.
func Live(o LiveOptions) (Deps, error) {
	if o.Timeout == 0 {
		o.Timeout = 10 * time.Second
	}
	newDNS := func(types ...uint16) (*dnsx.DNSX, error) {
		opts := dnsx.DefaultOptions
		opts.QuestionTypes, opts.MaxRetries, opts.Timeout = types, 2, o.Timeout
		return dnsx.New(opts)
	}
	hostDNS, err := newDNS(dns.TypeA, dns.TypeAAAA, dns.TypeCNAME)
	if err != nil {
		return Deps{}, err
	}
	apexDNS, err := newDNS(dns.TypeNS, dns.TypeMX, dns.TypeTXT, dns.TypeCAA)
	if err != nil {
		return Deps{}, err
	}
	ptrDNS, err := newDNS(dns.TypePTR)
	if err != nil {
		return Deps{}, err
	}
	cdn := cdncheck.New()

	dialer := o.Dialer
	if dialer == nil {
		dialer = &net.Dialer{Timeout: o.Timeout}
	}
	// Plain net/http so the guard sees every dial, redirects included. No
	// proxy from the environment; certificates are not verified (we only
	// read redirects and CSP, the TLS facts come from the prober).
	hc := &http.Client{
		Timeout: 2 * o.Timeout,
		Transport: &http.Transport{DialContext: dialer.DialContext, TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			TLSHandshakeTimeout: o.Timeout, ResponseHeaderTimeout: o.Timeout, DisableKeepAlives: true},
	}

	d := Deps{
		Resolve: func(_ context.Context, host string) (DNS, error) {
			r, err := hostDNS.QueryMultiple(host)
			if r == nil {
				return DNS{}, err
			}
			return DNS{A: r.A, AAAA: r.AAAA, CNAME: r.CNAME}, err
		},
		ApexDNS: func(_ context.Context, apex string) (DNS, error) {
			r, err := apexDNS.QueryMultiple(apex)
			if r == nil {
				return DNS{}, err
			}
			return DNS{NS: r.NS, MX: r.MX, TXT: r.TXT, CAA: r.CAA}, err
		},
		PTR: func(_ context.Context, ip string) ([]string, error) {
			r, err := ptrDNS.QueryMultiple(ip)
			if r == nil {
				return nil, err
			}
			return r.PTR, err
		},
		Probe: func(_ context.Context, host, ip string, port int) (*model.TLSResult, []model.Certificate, error) {
			return o.Prober.Probe(host, ip, port)
		},
		HTTP: func(ctx context.Context, host string) (HTTPResult, error) {
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/", nil)
			if err != nil {
				return HTTPResult{}, err
			}
			req.Header.Set("User-Agent", o.UserAgent)
			var r HTTPResult
			c := *hc // per call, so the redirect hook can collect this chain
			c.CheckRedirect = func(next *http.Request, via []*http.Request) error {
				if h := next.URL.Hostname(); h != host {
					r.Redirects = append(r.Redirects, h)
				}
				if len(via) >= 5 {
					return http.ErrUseLastResponse
				}
				return nil
			}
			resp, err := c.Do(req)
			if err != nil {
				return r, err
			}
			resp.Body.Close()
			r.CSP = cspHosts(resp.Header)
			return r, nil
		},
		LabelIP: func(ip string) (string, string) {
			ok, v, kind, err := cdn.Check(net.ParseIP(ip))
			if err != nil || !ok {
				return "", ""
			}
			return v, kind
		},
		LabelDNS: func(host string) (string, string) {
			ok, v, kind, err := cdn.CheckSuffix(host)
			if err != nil || !ok {
				return "", ""
			}
			return v, kind
		},
	}

	c := &client{ua: o.UserAgent, http: &http.Client{Timeout: 60 * time.Second}}
	off := ""
	if o.Offline {
		off = "offline"
	}
	add := func(s Source) {
		if off != "" {
			s.Skipped = off
		}
		d.Sources = append(d.Sources, s)
	}
	add(Source{Name: "crtsh", Kind: "ct", Every: 12 * time.Second, Query: c.crtsh})
	add(Source{Name: "certspotter", Kind: "ct", Every: 5 * time.Second, Query: c.certspotter})
	for _, name := range SubfinderSources {
		add(Source{Name: name, Kind: "passive", Every: 2 * time.Second, Query: subfinderSource(name, o.Timeout)})
	}
	add(Source{Name: "urlscan", Kind: "historical", Every: 3 * time.Second, Query: c.urlscan})
	otx := Source{Name: "otx", Kind: "historical", Every: 3 * time.Second, Query: c.otx(o.OTXKey)}
	if o.OTXKey == "" {
		otx.Skipped = "no key (set HASR_OTX_KEY)"
	}
	add(otx)
	if !o.Offline {
		rs := &ripestat{client: c, lim: rate.NewLimiter(rate.Every(150*time.Millisecond), 1), holders: map[string]string{}}
		d.IPInfo, d.OrgNets = rs.ipInfo, rs.orgNets
		d.OrgCT = c.crtshOrg
	} else {
		d.HTTP = nil // offline still probes TLS on targets; the GET is skipped too (it only feeds expansion)
	}
	return d, nil
}

// cspHosts lists host names in the response's Content-Security-Policy
// headers (enforced and report-only). Keywords, schemes and paths are dropped;
// "*.x.com" gives "x.com". <meta http-equiv> policies are not read.
func cspHosts(h http.Header) []string {
	var out []string
	for _, name := range []string{"Content-Security-Policy", "Content-Security-Policy-Report-Only"} {
		for _, v := range h.Values(name) {
			for _, t := range strings.FieldsFunc(v, func(r rune) bool { return r == ' ' || r == ';' || r == ',' || r == '\t' }) {
				if !strings.Contains(t, ".") || strings.HasPrefix(t, "'") {
					continue
				}
				if !strings.Contains(t, "://") {
					t = "https://" + t
				}
				u, err := url.Parse(strings.Replace(t, "*.", "", 1))
				if err != nil {
					continue
				}
				if hn := normHost(u.Hostname()); hn != "" && !slices.Contains(out, hn) {
					out = append(out, hn)
				}
			}
		}
	}
	return out
}

func subfinderSource(name string, timeout time.Duration) func(context.Context, string) ([]Lead, []model.Certificate, error) {
	return func(ctx context.Context, apex string) ([]Lead, []model.Certificate, error) {
		agent := passive.New([]string{name}, nil, false, false)
		var leads []Lead
		var firstErr error
		for r := range agent.EnumerateSubdomainsWithCtx(ctx, apex, "", 0, int(timeout.Seconds()), 60*time.Second) {
			switch r.Type {
			case subscraping.Subdomain:
				leads = append(leads, Lead{Name: r.Value, Via: model.ViaPassive, Source: name, Evidence: name})
			case subscraping.Error:
				if firstErr == nil {
					firstErr = r.Error
				}
			}
		}
		if len(leads) == 0 && firstErr != nil {
			return nil, nil, firstErr
		}
		return leads, nil, nil
	}
}

type client struct {
	ua   string
	http *http.Client
}

// getJSON fetches url into out. One retry on 5xx (crt.sh 502s are routine).
func (c *client) getJSON(ctx context.Context, u string, hdr map[string]string, out any) error {
	var lastErr error
	for attempt := range 2 {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(5 * time.Second):
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return err
		}
		req.Header.Set("User-Agent", c.ua)
		req.Header.Set("Accept", "application/json")
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		resp, err := c.http.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		resp.Body.Close()
		if resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("%s: HTTP %d", hostOf(u), resp.StatusCode)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("%s: HTTP %d", hostOf(u), resp.StatusCode)
		}
		if err != nil {
			return err
		}
		return json.Unmarshal(body, out)
	}
	return lastErr
}

func hostOf(u string) string {
	p, _ := url.Parse(u)
	if p == nil {
		return u
	}
	return p.Host
}

type crtshRow struct {
	ID         int64  `json:"id"`
	IssuerName string `json:"issuer_name"`
	NameValue  string `json:"name_value"`
	NotAfter   string `json:"not_after"`
}

func crtshLeads(rows []crtshRow, source string) []Lead {
	seen := map[string]bool{}
	var out []Lead
	for _, r := range rows {
		for _, n := range strings.Split(r.NameValue, "\n") {
			n = normHost(n)
			if n == "" || seen[n] {
				continue
			}
			seen[n] = true
			out = append(out, Lead{Name: n, Via: model.ViaCT, Source: source,
				Evidence: fmt.Sprintf("crt.sh id %d, not after %s", r.ID, r.NotAfter)})
		}
	}
	return out
}

// crtsh lists every certificate (expired included) naming the apex or a subdomain.
func (c *client) crtsh(ctx context.Context, apex string) ([]Lead, []model.Certificate, error) {
	var rows []crtshRow
	err := c.getJSON(ctx, "https://crt.sh/?q="+url.QueryEscape("%."+apex)+"&output=json", nil, &rows)
	return crtshLeads(rows, "crtsh"), nil, err
}

// crtshOrg searches certificates by Subject O (OV/EV), plan §5.1.
func (c *client) crtshOrg(ctx context.Context, org string) ([]Lead, error) {
	var rows []crtshRow
	err := c.getJSON(ctx, "https://crt.sh/?O="+url.QueryEscape(org)+"&output=json&exclude=expired", nil, &rows)
	ls := crtshLeads(rows, "crtsh-org")
	for i := range ls {
		ls[i].Via, ls[i].Evidence = model.ViaOrg, "crt.sh O="+org+"; "+ls[i].Evidence
	}
	return ls, err
}

// certspotter returns issuances with the certificate itself, so leads carry
// the Subject O. Unauthenticated use is for evaluation (plan §5.2): at most
// three pages per apex.
func (c *client) certspotter(ctx context.Context, apex string) ([]Lead, []model.Certificate, error) {
	var leads []Lead
	var certs []model.Certificate
	after := ""
	for range 3 {
		u := "https://api.certspotter.com/v1/issuances?include_subdomains=true&expand=dns_names&expand=cert&domain=" + url.QueryEscape(apex)
		if after != "" {
			u += "&after=" + after
		}
		var page []struct {
			ID       string   `json:"id"`
			DNSNames []string `json:"dns_names"`
			NotAfter string   `json:"not_after"`
			Cert     struct {
				Data string `json:"data"`
			} `json:"cert"`
		}
		if err := c.getJSON(ctx, u, nil, &page); err != nil {
			if len(leads) > 0 {
				break // keep what earlier pages gave
			}
			return nil, nil, err
		}
		if len(page) == 0 {
			break
		}
		for _, is := range page {
			var org []string
			if der, err := base64.StdEncoding.DecodeString(is.Cert.Data); err == nil {
				if ct, err := probe.FromDER(der); err == nil {
					certs = append(certs, ct)
					org = ct.SubjectOrg
				}
			}
			for _, n := range is.DNSNames {
				leads = append(leads, Lead{Name: n, Via: model.ViaCT, Source: "certspotter", Org: org,
					Evidence: "certspotter issuance " + is.ID + ", not after " + is.NotAfter})
			}
		}
		after = page[len(page)-1].ID
	}
	return leads, certs, nil
}

// urlscan: public scans of the domain (last 30 days without a key) give
// names with the addresses they had then.
func (c *client) urlscan(ctx context.Context, apex string) ([]Lead, []model.Certificate, error) {
	var r struct {
		Results []struct {
			Task struct {
				Time string `json:"time"`
			} `json:"task"`
			Page struct {
				Domain string `json:"domain"`
				IP     string `json:"ip"`
			} `json:"page"`
		} `json:"results"`
	}
	err := c.getJSON(ctx, "https://urlscan.io/api/v1/search/?size=100&q="+url.QueryEscape("domain:"+apex), nil, &r)
	var out []Lead
	for _, x := range r.Results {
		out = append(out, Lead{Name: x.Page.Domain, IP: x.Page.IP, Via: model.ViaHistoricalDNS, Source: "urlscan",
			Evidence: "urlscan scan " + x.Task.Time})
	}
	return out, nil, err
}

// otx: AlienVault OTX passive DNS (historical addresses with first/last seen).
func (c *client) otx(key string) func(context.Context, string) ([]Lead, []model.Certificate, error) {
	return func(ctx context.Context, apex string) ([]Lead, []model.Certificate, error) {
		var r struct {
			PassiveDNS []struct {
				Hostname string `json:"hostname"`
				Address  string `json:"address"`
				First    string `json:"first"`
				Last     string `json:"last"`
			} `json:"passive_dns"`
		}
		err := c.getJSON(ctx, "https://otx.alienvault.com/api/v1/indicators/domain/"+url.PathEscape(apex)+"/passive_dns",
			map[string]string{"X-OTX-API-KEY": key}, &r)
		var out []Lead
		for _, x := range r.PassiveDNS {
			l := Lead{Name: x.Hostname, Via: model.ViaHistoricalDNS, Source: "otx", Evidence: "OTX " + x.First + " – " + x.Last}
			if net.ParseIP(x.Address) != nil {
				l.IP = x.Address
			}
			out = append(out, l)
		}
		return out, nil, err
	}
}

// ripestat: RIPEstat Data API (no key; ≤ 8 concurrent per IP; sourceapp set).
type ripestat struct {
	*client
	lim     *rate.Limiter
	mu      sync.Mutex
	holders map[string]string
}

func (r *ripestat) get(ctx context.Context, call, resource string, out any) error {
	if err := r.lim.Wait(ctx); err != nil {
		return err
	}
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	u := "https://stat.ripe.net/data/" + call + "/data.json?sourceapp=hasr&resource=" + url.QueryEscape(resource)
	if err := r.getJSON(ctx, u, nil, &env); err != nil {
		return err
	}
	return json.Unmarshal(env.Data, out)
}

func (r *ripestat) holder(ctx context.Context, asn string) string {
	r.mu.Lock()
	h, ok := r.holders[asn]
	r.mu.Unlock()
	if ok {
		return h
	}
	var d struct {
		Holder string `json:"holder"`
	}
	if r.get(ctx, "as-overview", asn, &d) == nil {
		r.mu.Lock()
		r.holders[asn] = d.Holder
		r.mu.Unlock()
	}
	return d.Holder
}

func (r *ripestat) ipInfo(ctx context.Context, ip string) (IPInfo, error) {
	var d struct {
		ASNs   []string `json:"asns"`
		Prefix string   `json:"prefix"`
	}
	if err := r.get(ctx, "network-info", ip, &d); err != nil {
		return IPInfo{}, err
	}
	info := IPInfo{Prefix: d.Prefix}
	if len(d.ASNs) > 0 {
		info.ASN = "AS" + d.ASNs[0]
		info.Holder = r.holder(ctx, info.ASN)
	}
	return info, nil
}

// orgNets finds networks registered to the legal name. Exact (normalised)
// holder match → owned prefixes; partial match → candidate networks only.
func (r *ripestat) orgNets(ctx context.Context, org string) (owned, near []IPInfo, err error) {
	var d struct {
		Categories []struct {
			Category    string `json:"category"`
			Suggestions []struct {
				Label       string `json:"label"`
				Description string `json:"description"`
			} `json:"suggestions"`
		} `json:"categories"`
	}
	if err := r.get(ctx, "searchcomplete", org, &d); err != nil {
		return nil, nil, err
	}
	want := normOrg(org)
	for _, cat := range d.Categories {
		if cat.Category != "ASNs" {
			continue
		}
		for _, s := range cat.Suggestions {
			got := normOrg(s.Description)
			switch {
			case got == want:
				var p struct {
					Prefixes []struct {
						Prefix string `json:"prefix"`
					} `json:"prefixes"`
				}
				if err := r.get(ctx, "announced-prefixes", s.Label, &p); err != nil {
					return owned, near, err
				}
				for _, x := range p.Prefixes {
					owned = append(owned, IPInfo{Prefix: x.Prefix, ASN: s.Label, Holder: s.Description})
				}
			case want != "" && (strings.Contains(got, want) || strings.Contains(want, got)):
				near = append(near, IPInfo{ASN: s.Label, Holder: s.Description})
			}
		}
	}
	return owned, near, nil
}
