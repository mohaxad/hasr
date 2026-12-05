// Package discover is the bounded, scoped graph crawl of plan §5: seeds →
// passive names and CT → DNS → labels → TLS probe → HTTP → expand, with
// scope decisions (in-scope / candidate / third-party) and limits. Third
// parties and candidates are recorded, never probed.
//
// The crawl talks to the network only through Deps, so tests use fakes and
// the CLI wires real sources (live.go).
package discover

import (
	"context"
	"fmt"
	"net"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/mohaxad/hasr/internal/model"
)

// Lead is one name (or old address) a source or a probe pointed at.
type Lead struct {
	Name     string    // hostname
	IP       string    // historical-dns leads: the old address
	Via      model.Via // how it was found
	Source   string    // e.g. "crtsh", "tls", "dns"
	Evidence string
	Org      []string // Subject O of the certificate that named it, if any
	from     string   // node id that produced it (set by the crawler)
	depth    int      // depth of that node
}

// Source is a per-domain passive source (subfinder, CT, historical DNS).
type Source struct {
	Name  string
	Kind  string        // passive | ct | historical
	Every time.Duration // minimum interval between queries
	Query func(ctx context.Context, apex string) ([]Lead, []model.Certificate, error)
	// Skipped, when set, means the source is listed for coverage but off.
	Skipped string
}

// DNS holds the records the crawl uses.
type DNS struct {
	A, AAAA, CNAME, NS, MX, TXT, CAA []string
}

// HTTPResult is what one GET / tells us.
type HTTPResult struct {
	Redirects []string // hosts in the redirect chain, in order
	CSP       []string // hosts named in Content-Security-Policy
}

// IPInfo is the network an address sits in (RIPEstat).
type IPInfo struct {
	Prefix, ASN, Holder string
}

// Deps are the crawl's only contact with the network.
type Deps struct {
	Sources  []Source                                                                // per apex
	OrgCT    func(ctx context.Context, org string) ([]Lead, error)                   // crt.sh ?O= search; nil = off
	OrgNets  func(ctx context.Context, org string) (owned, near []IPInfo, err error) // RIPEstat org → ASNs → prefixes; nil = off
	Resolve  func(ctx context.Context, host string) (DNS, error)                     // A, AAAA, CNAME
	ApexDNS  func(ctx context.Context, apex string) (DNS, error)                     // NS, MX, TXT, CAA
	PTR      func(ctx context.Context, ip string) ([]string, error)
	Probe    func(ctx context.Context, host, ip string, port int) (*model.TLSResult, []model.Certificate, error)
	HTTP     func(ctx context.Context, host string) (HTTPResult, error) // nil = off
	LabelIP  func(ip string) (provider, kind string)                    // cdncheck: cdn | waf | cloud
	LabelDNS func(host string) (provider, kind string)                  // cdncheck suffix list
	IPInfo   func(ctx context.Context, ip string) (IPInfo, error)       // nil = off
}

// Target is an explicit --targets entry.
type Target struct {
	Host string
	Port int // 0 = Config.Ports
}

// Config bounds the crawl. Zero values get the CLI defaults of plan §5.3.
type Config struct {
	Seeds         []string
	Targets       []Target
	Orgs          []string // legal names (signal 1)
	CIDRs         []string // ranges the user says are theirs
	Depth         int
	MaxHosts      int
	MaxApexes     int
	Ports         []int
	Strict        bool // confirm every new apex
	Sweep         bool // PTR + 443 sweep of owned ranges
	Budget        time.Duration
	Workers       int
	PerIP         int
	SourceTimeout time.Duration
	Log           func(format string, args ...any)
	OnEndpoint    func(model.Endpoint) // called after each probe (hasr serve progress); may be nil
	// PublicOnly: never probe an address Blocked lists (hosted mode and
	// seed-only CLI scans). The live dialer refuses them too; this keeps them
	// out of the queue and the report.
	PublicOnly bool
	// OptOut: domains whose owners asked not to be scanned; they and their
	// subdomains are recorded but never queried, probed or expanded.
	OptOut []string
}

func (c *Config) defaults() {
	if c.Depth == 0 {
		c.Depth = 3
	}
	if c.MaxHosts == 0 {
		c.MaxHosts = 5000
	}
	if c.MaxApexes == 0 {
		c.MaxApexes = 50
	}
	if len(c.Ports) == 0 {
		c.Ports = []int{443}
	}
	if c.Workers == 0 {
		c.Workers = 10
	}
	if c.PerIP == 0 {
		c.PerIP = 2
	}
	if c.SourceTimeout == 0 {
		c.SourceTimeout = 90 * time.Second
	}
	if c.Log == nil {
		c.Log = func(string, ...any) {}
	}
}

// Result is everything the crawl produced; cmd/hasr folds it into an Inventory.
type Result struct {
	Graph        model.Graph
	Endpoints    []model.Endpoint
	Certificates []model.Certificate
	Sources      []model.SourceStatus
	Orgs         []string
}

type parentLink struct {
	from string
	via  model.Via
}

type crawler struct {
	cfg  Config
	deps Deps

	mu        sync.Mutex
	nodes     map[string]*model.Node
	edges     []model.Edge
	edgeSeen  map[string]bool
	parent    map[string]parentLink
	apexes    map[string]bool // confirmed
	expanded  map[string]bool // apex passive-queried
	orgs      map[string]string
	owned     []*net.IPNet
	swept     map[string]bool
	hostCount int
	certs     map[string]model.Certificate
	endpoints []model.Endpoint
	status    map[string]*model.SourceStatus
	limiters  map[string]*rate.Limiter
	ipSem     map[string]chan struct{}
	nsCache   map[string]bool
	queue     []queued // hosts to process at the next level
}

type queued struct {
	host  string
	ip    string // set for an old address inside an owned range
	depth int
}

// Run crawls and returns the result. It never fails as a whole: source and
// probe errors are recorded in Result.Sources and on endpoints.
func Run(ctx context.Context, cfg Config, deps Deps) Result {
	cfg.defaults()
	if cfg.Budget > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, cfg.Budget)
		defer cancel()
	}
	c := &crawler{cfg: cfg, deps: deps, nodes: map[string]*model.Node{}, edgeSeen: map[string]bool{},
		parent: map[string]parentLink{}, apexes: map[string]bool{}, expanded: map[string]bool{},
		orgs: map[string]string{}, swept: map[string]bool{}, certs: map[string]model.Certificate{},
		status: map[string]*model.SourceStatus{}, limiters: map[string]*rate.Limiter{},
		ipSem: map[string]chan struct{}{}, nsCache: map[string]bool{}}
	for _, s := range deps.Sources {
		st := c.st(s.Name, s.Kind)
		st.Skipped = s.Skipped
	}
	c.start(ctx)
	for depth := 0; depth <= cfg.Depth && ctx.Err() == nil; depth++ {
		var leads []Lead
		leads = append(leads, c.expandApexes(ctx)...)
		leads = append(leads, c.sweep(ctx)...)
		batch := c.queue
		c.queue = nil
		leads = append(leads, c.processHosts(ctx, batch)...)
		for _, l := range leads {
			c.decide(ctx, l)
		}
		if len(c.queue) == 0 && !c.pendingApexes() && !c.pendingSweep() {
			break
		}
	}
	return c.result()
}

// start records seeds, targets, user ranges and org lookups.
func (c *crawler) start(ctx context.Context) {
	for _, s := range c.cfg.Seeds {
		s = normHost(s)
		if s == "" || apexOf(s) == "" || c.optedOut(s) { // a public suffix (com.sa, github.io) is not a seed
			c.cfg.Log("seed %q skipped: public suffix, invalid or opted out", s)
			continue
		}
		c.addNode(model.NodeApex, s, model.InScope, "scope-seed", 0)
		c.apexes[s] = true
		c.addNode(model.NodeHost, s, model.InScope, "scope-seed", 0)
		c.edge(model.NodeID(model.NodeApex, s), model.NodeID(model.NodeHost, s), model.ViaSeed, "", "")
		c.enqueue(s, "", 0)
	}
	for _, t := range c.cfg.Targets {
		h := strings.ToLower(t.Host)
		c.addNode(model.NodeHost, h, model.InScope, "scope-target", 0)
		c.enqueue(h, "", 0)
	}
	for _, o := range c.cfg.Orgs {
		c.orgs[normOrg(o)] = o
	}
	for _, cidr := range c.cfg.CIDRs {
		if _, n, err := net.ParseCIDR(cidr); err == nil {
			c.owned = append(c.owned, n)
			c.addNode(model.NodePrefix, n.String(), model.InScope, "scope-user-prefix", 0)
		}
	}
	for _, o := range c.cfg.Orgs {
		if c.deps.OrgNets != nil {
			st := c.st("ripestat-org", "ripestat")
			owned, near, err := c.deps.OrgNets(ctx, o)
			c.count(st, len(owned)+len(near), err)
			for _, p := range owned {
				c.ownPrefix(p, "", "organisation search: "+p.Holder)
			}
			for _, p := range near {
				id := c.addNode(model.NodePrefix, p.ASN, model.Candidate, "scope-candidate-asn", 0)
				c.nodes[id].ASHolder = p.Holder
			}
		}
		if c.deps.OrgCT != nil {
			st := c.st("crtsh-org", "ct")
			leads, err := c.deps.OrgCT(ctx, o)
			c.count(st, len(leads), err)
			for _, l := range leads {
				l.from, l.Org = "", []string{o}
				c.decide(ctx, l)
			}
		}
	}
}

func (c *crawler) enqueue(host, ip string, depth int) {
	if c.optedOut(host) {
		return
	}
	c.queue = append(c.queue, queued{host, ip, depth})
}

func (c *crawler) pendingApexes() bool {
	for a := range c.apexes {
		if !c.expanded[a] {
			return true
		}
	}
	return false
}

func (c *crawler) pendingSweep() bool {
	if !c.cfg.Sweep {
		return false
	}
	for _, n := range c.owned {
		if !c.swept[n.String()] {
			return true
		}
	}
	return false
}

// expandApexes runs every source once per newly confirmed apex, plus the
// apex DNS records (NS, MX, SPF, CAA).
func (c *crawler) expandApexes(ctx context.Context) []Lead {
	var todo []string
	for a := range c.apexes {
		if !c.expanded[a] {
			todo = append(todo, a)
			c.expanded[a] = true
		}
	}
	sort.Strings(todo)
	var mu sync.Mutex
	var leads []Lead
	add := func(ls []Lead) { mu.Lock(); leads = append(leads, ls...); mu.Unlock() }
	var wg sync.WaitGroup
	for _, apex := range todo {
		from := model.NodeID(model.NodeApex, apex)
		depth := c.nodes[from].Depth
		// Sources run in parallel with each other; each is paced by its own limiter.
		for _, s := range c.deps.Sources {
			if s.Skipped != "" {
				continue
			}
			wg.Go(func() {
				if err := c.limiter(s.Name, s.Every).Wait(ctx); err != nil {
					return
				}
				sctx, cancel := context.WithTimeout(ctx, c.cfg.SourceTimeout)
				defer cancel()
				ls, certs, err := s.Query(sctx, apex)
				c.mu.Lock()
				c.count(c.st(s.Name, s.Kind), len(ls), err)
				for _, cert := range certs {
					c.certs[cert.ID] = cert
				}
				c.mu.Unlock()
				for i := range ls {
					ls[i].from, ls[i].depth = from, depth
					if ls[i].Source == "" {
						ls[i].Source = s.Name
					}
				}
				add(ls)
			})
		}
		if c.deps.ApexDNS != nil {
			wg.Go(func() {
				d, err := c.deps.ApexDNS(ctx, apex)
				c.mu.Lock()
				c.count(c.st("dns", "dns"), 1, err)
				c.mu.Unlock()
				add(apexDNSLeads(d, from, depth))
			})
		}
	}
	wg.Wait()
	return leads
}

func apexDNSLeads(d DNS, from string, depth int) []Lead {
	var out []Lead
	add := func(name string, via model.Via, ev string) {
		out = append(out, Lead{Name: name, Via: via, Source: "dns", Evidence: ev, from: from, depth: depth})
	}
	for _, mx := range d.MX {
		add(mx, model.ViaMX, "MX "+mx)
	}
	for _, ns := range d.NS {
		add(ns, model.ViaNS, "NS "+ns)
	}
	for _, t := range d.TXT {
		if !strings.HasPrefix(strings.ToLower(t), "v=spf1") {
			continue
		}
		for _, f := range strings.Fields(t) {
			f = strings.ToLower(f)
			for _, p := range []string{"include:", "redirect="} {
				if v, ok := strings.CutPrefix(f, p); ok {
					add(v, model.ViaSPF, "SPF "+f)
				}
			}
		}
	}
	for _, caa := range d.CAA {
		// "0 issue \"letsencrypt.org\"" or bare value
		v := strings.Trim(caa[strings.LastIndex(caa, " ")+1:], `"`)
		if i := strings.Index(v, ";"); i >= 0 {
			v = v[:i]
		}
		add(v, model.ViaCAA, "CAA "+caa)
	}
	return out
}

// processHosts resolves, labels, probes and fetches each queued host.
func (c *crawler) processHosts(ctx context.Context, batch []queued) []Lead {
	var mu sync.Mutex
	var leads []Lead
	jobs := make(chan queued)
	var wg sync.WaitGroup
	for range c.cfg.Workers {
		wg.Go(func() {
			for q := range jobs {
				ls := c.processHost(ctx, q)
				mu.Lock()
				leads = append(leads, ls...)
				mu.Unlock()
			}
		})
	}
	for _, q := range batch {
		if ctx.Err() != nil {
			break
		}
		jobs <- q
	}
	close(jobs)
	wg.Wait()
	return leads
}

func (c *crawler) processHost(ctx context.Context, q queued) []Lead {
	hostID := model.NodeID(model.NodeHost, q.host)
	var leads []Lead
	lead := func(name string, via model.Via, src, ev string, org []string) {
		leads = append(leads, Lead{Name: name, Via: via, Source: src, Evidence: ev, Org: org, from: hostID, depth: q.depth})
	}

	ips := []string{q.ip}
	if q.ip == "" {
		if net.ParseIP(q.host) != nil {
			ips = []string{q.host}
		} else {
			d, err := c.deps.Resolve(ctx, q.host)
			c.mu.Lock()
			c.count(c.st("dns", "dns"), 1, err)
			resolves := len(d.A)+len(d.AAAA) > 0
			if n := c.nodes[hostID]; n != nil {
				n.Resolves = &resolves
				if !resolves {
					n.Reason = "scope-retired"
				}
			}
			c.mu.Unlock()
			for _, cn := range d.CNAME {
				lead(cn, model.ViaCNAME, "dns", "CNAME "+cn, nil)
			}
			ips = append(d.A, d.AAAA...)
		}
	}
	if c.cfg.PublicOnly {
		ips = slices.DeleteFunc(ips, Blocked)
		if len(ips) == 0 {
			c.mu.Lock()
			if n := c.nodes[hostID]; n != nil && n.Resolves != nil && *n.Resolves {
				n.State, n.Reason = model.Candidate, "scope-private-address"
			}
			c.mu.Unlock()
		}
	}
	if len(ips) == 0 {
		return leads
	}
	ip := ips[0] // ponytail: first address only; add --scan-all-ips when load balancers matter
	ipID := c.labelIP(ctx, hostID, ip, q.ip != "")
	terminatedBy := ""
	c.mu.Lock()
	if n := c.nodes[ipID]; n != nil && (n.ProviderKind == "cdn" || n.ProviderKind == "waf") {
		terminatedBy = n.Provider
	}
	c.mu.Unlock()
	if terminatedBy != "" {
		vid := c.addNode(model.NodeVendor, terminatedBy, model.ThirdParty, "scope-third-cdn", q.depth)
		c.edge(hostID, vid, model.ViaTerminatedBy, "cdncheck", ip)
	}

	sni := q.host
	if net.ParseIP(q.host) != nil {
		sni = ""
	}
	for _, port := range c.cfg.Ports {
		release := c.acquire(ip)
		t0 := time.Now().UTC()
		tlsRes, certs, err := c.deps.Probe(ctx, sni, ip, port)
		release()
		loc := fmt.Sprintf("%s:%d", q.host, port)
		if q.ip != "" {
			loc += "@" + ip
		}
		ep := model.Endpoint{ID: model.StableID("endpoint", loc), Location: loc, Host: q.host, IP: ip, Port: port,
			Environment: "external", Observed: t0, TLS: tlsRes, TerminatedBy: terminatedBy, HistoricalIP: q.ip != ""}
		if isPrivateIP(ip) {
			ep.Environment = "internal"
		}
		c.mu.Lock()
		c.count(c.st("tls", "tls"), 1, err)
		if err != nil {
			ep.Error = err.Error()
		}
		for _, ct := range certs {
			c.certs[ct.ID] = ct
		}
		c.endpoints = append(c.endpoints, ep)
		c.mu.Unlock()
		if c.cfg.OnEndpoint != nil {
			c.cfg.OnEndpoint(ep)
		}
		if len(certs) == 0 {
			continue
		}
		leaf := certs[0]
		orgMatch := c.orgMatch(leaf.SubjectOrg)
		if c.learnOrg(q, leaf) {
			orgMatch = true
		}
		if sharedCert(leaf, terminatedBy != "", orgMatch) {
			continue
		}
		var org []string
		if orgMatch {
			org = leaf.SubjectOrg
		}
		for _, san := range leaf.SANs {
			lead(san, model.ViaSAN, "tls", "certificate "+leaf.SHA256[:16]+orgNote(leaf), org)
		}
	}

	if c.deps.HTTP != nil && net.ParseIP(q.host) == nil {
		release := c.acquire(ip)
		h, err := c.deps.HTTP(ctx, q.host)
		release()
		c.mu.Lock()
		c.count(c.st("http", "http"), 1, err)
		c.mu.Unlock()
		for _, r := range h.Redirects {
			lead(r, model.ViaRedirect, "http", "redirect from https://"+q.host+"/", nil)
		}
		for _, s := range h.CSP {
			lead(s, model.ViaCSP, "http", "CSP of https://"+q.host+"/", nil)
		}
	}
	return leads
}

func orgNote(c model.Certificate) string {
	if len(c.SubjectOrg) == 0 {
		return ""
	}
	return ", O=" + strings.Join(c.SubjectOrg, "; ")
}

// learnOrg records the Subject O of a certificate on a seed host as the
// institution's (signal 1 then compares other certificates with it). Only
// certificates naming the seed itself, and not multi-tenant, count.
func (c *crawler) learnOrg(q queued, leaf model.Certificate) bool {
	if q.depth != 0 || len(leaf.SubjectOrg) == 0 || sharedCert(leaf, false, true) || !slices.ContainsFunc(leaf.SANs, func(s string) bool { return normHost(s) == q.host }) {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.apexes[q.host]; !ok {
		return false // targets and IPs do not teach us the institution's name
	}
	for _, o := range leaf.SubjectOrg {
		c.orgs[normOrg(o)] = o
	}
	return true
}

func (c *crawler) orgMatch(orgs []string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, o := range orgs {
		if _, ok := c.orgs[normOrg(o)]; ok && normOrg(o) != "" {
			return true
		}
	}
	return false
}

// labelIP adds the address node with CDN/cloud and network labels and, when
// the network holder is the institution, marks its prefix as owned.
func (c *crawler) labelIP(ctx context.Context, hostID, ip string, historical bool) string {
	c.mu.Lock()
	ipID := model.NodeID(model.NodeIP, ip)
	_, seen := c.nodes[ipID]
	depth := 0
	if n := c.nodes[hostID]; n != nil {
		depth = n.Depth
	}
	c.mu.Unlock()
	via := model.ViaA
	if historical {
		via = model.ViaHistoricalDNS
	}
	if !seen {
		c.addNode(model.NodeIP, ip, model.InScope, "", depth)
		if c.deps.LabelIP != nil {
			p, k := c.deps.LabelIP(ip)
			c.mu.Lock()
			c.nodes[ipID].Provider, c.nodes[ipID].ProviderKind = p, k
			c.mu.Unlock()
		}
		c.mu.Lock()
		haveOrg := len(c.orgs) > 0
		c.mu.Unlock()
		if c.deps.IPInfo != nil && haveOrg {
			info, err := c.deps.IPInfo(ctx, ip)
			c.mu.Lock()
			c.count(c.st("ripestat-ip", "ripestat"), 1, err)
			c.nodes[ipID].ASN, c.nodes[ipID].ASHolder = info.ASN, info.Holder
			_, mine := c.orgs[normOrg(info.Holder)]
			c.mu.Unlock()
			if err == nil && mine && info.Prefix != "" {
				c.ownPrefix(info, ipID, "network holder "+info.Holder)
			}
		}
	}
	c.edge(hostID, ipID, via, "dns", "")
	return ipID
}

func (c *crawler) ownPrefix(p IPInfo, from, evidence string) {
	_, n, err := net.ParseCIDR(p.Prefix)
	if err != nil {
		return
	}
	c.mu.Lock()
	for _, o := range c.owned {
		if o.String() == n.String() {
			c.mu.Unlock()
			return
		}
	}
	c.owned = append(c.owned, n)
	c.mu.Unlock()
	id := c.addNode(model.NodePrefix, n.String(), model.InScope, "scope-owned-prefix", 0)
	c.mu.Lock()
	c.nodes[id].ASN, c.nodes[id].ASHolder = p.ASN, p.Holder
	c.mu.Unlock()
	if from != "" {
		c.edge(from, id, model.ViaASN, "ripestat", evidence)
	}
}

func (c *crawler) inOwned(ip string) bool {
	a := net.ParseIP(ip)
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, n := range c.owned {
		if a != nil && n.Contains(a) {
			return true
		}
	}
	return false
}

// sweep runs PTR and a 443 handshake on every address of newly owned
// ranges (CLI opt-in, --sweep), sharing the host cap.
func (c *crawler) sweep(ctx context.Context) []Lead {
	if !c.cfg.Sweep {
		return nil
	}
	var leads []Lead
	for _, n := range slices.Clone(c.owned) {
		if c.swept[n.String()] {
			continue
		}
		c.swept[n.String()] = true
		from := model.NodeID(model.NodePrefix, n.String())
		for ip := n.IP.Mask(n.Mask); n.Contains(ip) && ctx.Err() == nil; ip = nextIP(ip) {
			c.mu.Lock()
			full := c.hostCount >= c.cfg.MaxHosts
			c.mu.Unlock()
			if full {
				break
			}
			s := ip.String()
			if c.deps.PTR != nil {
				names, err := c.deps.PTR(ctx, s)
				c.mu.Lock()
				c.count(c.st("dns-ptr", "dns"), len(names), err)
				c.mu.Unlock()
				for _, name := range names {
					leads = append(leads, Lead{Name: name, Via: model.ViaPTR, Source: "dns", Evidence: "PTR " + s, from: from})
				}
			}
			release := c.acquire(s)
			_, certs, err := c.deps.Probe(ctx, "", s, 443)
			release()
			if err != nil || len(certs) == 0 {
				continue
			}
			c.mu.Lock()
			c.hostCount++
			c.certs[certs[0].ID] = certs[0]
			c.mu.Unlock()
			var org []string
			if c.orgMatch(certs[0].SubjectOrg) {
				org = certs[0].SubjectOrg
			}
			for _, san := range certs[0].SANs {
				leads = append(leads, Lead{Name: san, Via: model.ViaSweep, Source: "tls", Evidence: "certificate on " + s + ":443" + orgNote(certs[0]), Org: org, from: from})
			}
		}
	}
	return leads
}

func nextIP(ip net.IP) net.IP {
	out := slices.Clone(ip)
	for i := len(out) - 1; i >= 0; i-- {
		out[i]++
		if out[i] != 0 {
			break
		}
	}
	return out
}

// decide applies the scope rules of plan §5.3 to one lead.
func (c *crawler) decide(ctx context.Context, l Lead) {
	name := normHost(l.Name)
	if name == "" {
		return
	}
	from := l.from
	d := l.depth + 1
	if from == "" { // org search: hangs off the organisation's first seed
		d = 1
		if len(c.cfg.Seeds) > 0 {
			from = model.NodeID(model.NodeApex, normHost(c.cfg.Seeds[0]))
		}
	}
	hostID := model.NodeID(model.NodeHost, name)

	if c.optedOut(name) {
		id := c.addNode(model.NodeHost, name, model.Candidate, "scope-opted-out", d)
		c.edge(from, id, l.Via, l.Source, l.Evidence)
		return
	}
	if l.IP != "" { // historical address for a name
		c.decideOldIP(name, l, d)
		return
	}
	c.mu.Lock()
	_, exists := c.nodes[hostID]
	c.mu.Unlock()
	if exists {
		c.edge(from, hostID, l.Via, l.Source, l.Evidence)
		return
	}

	if c.underConfirmed(name) {
		c.acceptHost(name, from, l, d, "scope-under-apex")
		return
	}
	third := func(reason, provider, kind string) {
		id := c.addNode(model.NodeHost, name, model.ThirdParty, reason, d)
		c.mu.Lock()
		c.nodes[id].Provider, c.nodes[id].ProviderKind = provider, kind
		c.mu.Unlock()
		c.edge(from, id, l.Via, l.Source, l.Evidence)
	}
	switch l.Via {
	case model.ViaMX:
		third("scope-third-mx", apexOf(name), "mail")
		return
	case model.ViaSPF:
		third("scope-third-spf", apexOf(name), "mail")
		return
	case model.ViaNS:
		third("scope-third-ns", apexOf(name), "dns")
		return
	case model.ViaCAA:
		third("scope-third-ca", apexOf(name), "ca")
		return
	}
	if ps := privateSuffix(name); ps != "" {
		third("scope-third-psl", ps, "saas")
		return
	}
	if c.deps.LabelDNS != nil {
		if p, k := c.deps.LabelDNS(name); p != "" {
			third("scope-third-cdn", p, k)
			return
		}
	}
	if l.Via == model.ViaCNAME {
		third("scope-third-cname", apexOf(name), "")
		return
	}

	// A new registrable domain.
	apex := apexOf(name)
	if apex == "" { // the name is itself a public suffix
		return
	}
	reason := ""
	if len(l.Org) > 0 && c.orgMatch(l.Org) {
		reason = "scope-same-org"
	} else if c.nsUnderConfirmed(ctx, apex) {
		reason = "scope-ns-under-apex"
	}
	candidate := func(r string) {
		id := c.addNode(model.NodeHost, name, model.Candidate, r, d)
		c.edge(from, id, l.Via, l.Source, l.Evidence)
	}
	c.mu.Lock()
	nApex := len(c.apexes)
	c.mu.Unlock()
	switch {
	case reason == "":
		r := map[model.Via]string{model.ViaRedirect: "scope-candidate-redirect", model.ViaCSP: "scope-candidate-csp",
			model.ViaPTR: "scope-candidate-ptr"}[l.Via]
		if r == "" {
			r = "scope-candidate-san" // SAN, sweep, CT name with no organisation match
		}
		candidate(r)
	case c.cfg.Strict:
		candidate("scope-candidate-strict")
	case d > c.cfg.Depth:
		candidate("scope-candidate-depth")
	case nApex >= c.cfg.MaxApexes:
		candidate("scope-candidate-cap")
	default:
		apexID := c.addNode(model.NodeApex, apex, model.InScope, reason, d)
		c.mu.Lock()
		c.apexes[apex] = true
		c.mu.Unlock()
		c.edge(from, apexID, l.Via, l.Source, l.Evidence)
		if name == apex {
			c.acceptHost(name, apexID, Lead{Via: model.ViaSeed}, d, reason)
		} else {
			c.acceptHost(apex, apexID, Lead{Via: model.ViaSeed}, d, reason)
			c.acceptHost(name, from, l, d, "scope-under-apex")
		}
	}
}

func (c *crawler) acceptHost(name, from string, l Lead, d int, reason string) {
	c.mu.Lock()
	full := c.hostCount >= c.cfg.MaxHosts
	if !full && d <= c.cfg.Depth {
		c.hostCount++
	}
	c.mu.Unlock()
	switch {
	case d > c.cfg.Depth:
		reason = "scope-candidate-depth"
	case full:
		reason = "scope-candidate-cap"
	}
	state := model.InScope
	if reason == "scope-candidate-depth" || reason == "scope-candidate-cap" {
		state = model.Candidate
	}
	id := c.addNode(model.NodeHost, name, state, reason, d)
	c.edge(from, id, l.Via, l.Source, l.Evidence)
	if state == model.InScope {
		c.mu.Lock()
		c.enqueue(name, "", d)
		c.mu.Unlock()
	}
}

// decideOldIP: an old address is probed (with the old name as SNI) only if
// it sits in a range confirmed as the institution's; otherwise candidate.
func (c *crawler) decideOldIP(name string, l Lead, d int) {
	if net.ParseIP(l.IP) == nil || !c.underConfirmed(name) {
		return
	}
	hostID := model.NodeID(model.NodeHost, name)
	c.mu.Lock()
	_, known := c.nodes[hostID]
	c.mu.Unlock()
	if !known {
		c.acceptHost(name, l.from, Lead{Via: l.Via, Source: l.Source, Evidence: l.Evidence}, d, "scope-under-apex")
	}
	ipID := model.NodeID(model.NodeIP, l.IP)
	c.mu.Lock()
	_, seen := c.nodes[ipID]
	c.mu.Unlock()
	if seen {
		c.edge(hostID, ipID, model.ViaHistoricalDNS, l.Source, l.Evidence)
		return
	}
	if c.inOwned(l.IP) && d <= c.cfg.Depth {
		c.mu.Lock()
		c.enqueue(name, l.IP, d)
		c.mu.Unlock()
		return // labelIP adds the node and edge when probed
	}
	c.addNode(model.NodeIP, l.IP, model.Candidate, "scope-candidate-old-ip", d)
	c.edge(hostID, ipID, model.ViaHistoricalDNS, l.Source, l.Evidence)
}

func (c *crawler) optedOut(name string) bool {
	return slices.ContainsFunc(c.cfg.OptOut, func(o string) bool { return under(name, normHost(o)) })
}

func (c *crawler) underConfirmed(name string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for a := range c.apexes {
		if under(name, a) {
			return true
		}
	}
	return false
}

// nsUnderConfirmed is signal 2: the new apex's name servers are hosts under
// an already confirmed apex.
func (c *crawler) nsUnderConfirmed(ctx context.Context, apex string) bool {
	if c.deps.ApexDNS == nil || apex == "" {
		return false
	}
	c.mu.Lock()
	v, ok := c.nsCache[apex]
	c.mu.Unlock()
	if ok {
		return v
	}
	d, err := c.deps.ApexDNS(ctx, apex)
	v = err == nil && len(d.NS) > 0
	for _, ns := range d.NS {
		v = v && c.underConfirmed(normHost(ns))
	}
	c.mu.Lock()
	c.nsCache[apex] = v
	c.mu.Unlock()
	return v
}

func (c *crawler) acquire(ip string) func() {
	c.mu.Lock()
	s, ok := c.ipSem[ip]
	if !ok {
		s = make(chan struct{}, c.cfg.PerIP)
		c.ipSem[ip] = s
	}
	c.mu.Unlock()
	s <- struct{}{}
	return func() { <-s }
}

func (c *crawler) limiter(name string, every time.Duration) *rate.Limiter {
	c.mu.Lock()
	defer c.mu.Unlock()
	l, ok := c.limiters[name]
	if !ok {
		l = rate.NewLimiter(rate.Inf, 1)
		if every > 0 {
			l = rate.NewLimiter(rate.Every(every), 1)
		}
		c.limiters[name] = l
	}
	return l
}

// addNode creates a node if new and returns its id. First decision wins:
// later sightings only add edges ("also seen via").
func (c *crawler) addNode(t model.NodeType, name string, state model.ScopeState, reason string, depth int) string {
	id := model.NodeID(t, name)
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.nodes[id]; !ok {
		c.nodes[id] = &model.Node{ID: id, Type: t, Name: strings.ToLower(name), State: state, Reason: reason, Depth: depth, FirstSeen: time.Now().UTC()}
	}
	return id
}

func (c *crawler) edge(from, to string, via model.Via, source, evidence string) {
	if from == "" || from == to {
		return
	}
	key := from + ">" + to + ">" + string(via)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.edgeSeen[key] {
		return
	}
	c.edgeSeen[key] = true
	c.edges = append(c.edges, model.Edge{From: from, To: to, Via: via, Source: source, Evidence: evidence, Time: time.Now().UTC()})
	if _, ok := c.parent[to]; !ok {
		c.parent[to] = parentLink{from, via}
	}
}

// st returns the status row for a source; callers hold c.mu or are single-threaded.
func (c *crawler) st(name, kind string) *model.SourceStatus {
	s, ok := c.status[name]
	if !ok {
		s = &model.SourceStatus{Name: name, Kind: kind}
		c.status[name] = s
	}
	return s
}

func (c *crawler) count(s *model.SourceStatus, results int, err error) {
	s.Queries++
	if err != nil {
		s.Failed++
		if len(s.Errors) < 5 {
			s.Errors = append(s.Errors, err.Error())
		}
		return
	}
	s.Answered++
	s.Results += results
}

// path walks the spanning tree back to a root: "seed → via → name …".
func (c *crawler) path(id string) []string {
	var out []string
	seen := map[string]bool{}
	for id != "" && !seen[id] {
		seen[id] = true
		p, ok := c.parent[id]
		name := id
		if n := c.nodes[id]; n != nil {
			name = n.Name
		}
		if !ok {
			out = append(out, name)
			break
		}
		out = append(out, string(p.via)+" → "+name)
		id = p.from
	}
	slices.Reverse(out)
	return out
}

func (c *crawler) result() Result {
	var r Result
	for _, n := range c.nodes {
		r.Graph.Nodes = append(r.Graph.Nodes, *n)
	}
	sort.Slice(r.Graph.Nodes, func(i, j int) bool { return r.Graph.Nodes[i].ID < r.Graph.Nodes[j].ID })
	r.Graph.Edges = c.edges
	for _, e := range c.endpoints {
		e.DiscoveredVia = c.path(model.NodeID(model.NodeHost, e.Host))
		r.Endpoints = append(r.Endpoints, e)
	}
	sort.Slice(r.Endpoints, func(i, j int) bool { return r.Endpoints[i].Location < r.Endpoints[j].Location })
	for _, ct := range c.certs {
		r.Certificates = append(r.Certificates, ct)
	}
	sort.Slice(r.Certificates, func(i, j int) bool { return r.Certificates[i].ID < r.Certificates[j].ID })
	for _, s := range c.status {
		r.Sources = append(r.Sources, *s)
	}
	sort.Slice(r.Sources, func(i, j int) bool { return r.Sources[i].Name < r.Sources[j].Name })
	for _, o := range c.orgs {
		r.Orgs = append(r.Orgs, o)
	}
	sort.Strings(r.Orgs)
	return r
}
