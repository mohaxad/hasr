package output

import (
	"bytes"
	_ "embed"
	"fmt"
	"html/template"
	"sort"
	"strings"
	"time"

	"github.com/mohaxad/hasr/internal/classify"
	"github.com/mohaxad/hasr/internal/model"
)

//go:embed report.tmpl.html
var reportTmpl string

// treeNode is one node of the crawl's spanning tree (plan §5.4).
type treeNode struct {
	Node     model.Node
	Via      string
	Source   string
	Evidence string
	Parent   string
	Also     []string // other routes to this node
	Children []*treeNode
	Open     bool
}

// buildTree turns the graph into a spanning tree: the first (shallowest)
// route to a node is its parent edge; later routes become "also seen via".
func buildTree(inv *model.Inventory) (roots []*treeNode, nodes, edges int) {
	byID := map[string]*model.Node{}
	for i := range inv.Graph.Nodes {
		byID[inv.Graph.Nodes[i].ID] = &inv.Graph.Nodes[i]
	}
	out := map[string][]model.Edge{}
	hasIn := map[string]bool{}
	for _, e := range inv.Graph.Edges {
		if byID[e.From] == nil || byID[e.To] == nil {
			continue
		}
		out[e.From] = append(out[e.From], e)
		hasIn[e.To] = true
	}
	for k := range out {
		es := out[k]
		sort.SliceStable(es, func(i, j int) bool { return byID[es[i].To].Name < byID[es[j].To].Name })
	}
	var order []*model.Node
	for i := range inv.Graph.Nodes {
		if n := &inv.Graph.Nodes[i]; !hasIn[n.ID] {
			order = append(order, n)
		}
	}
	sort.SliceStable(order, func(i, j int) bool {
		if order[i].Depth != order[j].Depth {
			return order[i].Depth < order[j].Depth
		}
		return order[i].Name < order[j].Name
	})
	made := map[string]*treeNode{}
	var queue []*treeNode
	add := func(n *model.Node) *treeNode {
		t := &treeNode{Node: *n}
		made[n.ID] = t
		queue = append(queue, t)
		return t
	}
	run := func() {
		for len(queue) > 0 {
			t := queue[0]
			queue = queue[1:]
			for _, e := range out[t.Node.ID] {
				if c, ok := made[e.To]; ok {
					if c.Parent != t.Node.Name || c.Via != string(e.Via) {
						c.Also = append(c.Also, describeEdge(t.Node.Name, e))
					}
					continue
				}
				c := add(byID[e.To])
				c.Parent, c.Via, c.Source, c.Evidence = t.Node.Name, string(e.Via), e.Source, e.Evidence
				t.Children = append(t.Children, c)
			}
		}
	}
	for _, n := range order {
		roots = append(roots, add(n))
	}
	run()
	// Anything left sits on a cycle with no entry point: make it a root.
	for i := range inv.Graph.Nodes {
		if n := &inv.Graph.Nodes[i]; made[n.ID] == nil {
			roots = append(roots, add(n))
			run()
		}
	}
	var mark func(t *treeNode, d int)
	mark = func(t *treeNode, d int) {
		t.Open = d < 2
		for _, c := range t.Children {
			mark(c, d+1)
		}
	}
	for _, r := range roots {
		mark(r, 0)
	}
	return roots, len(inv.Graph.Nodes), len(inv.Graph.Edges)
}

func describeEdge(from string, e model.Edge) string {
	s := from + " → " + string(e.Via)
	if e.Source != "" {
		s += " (" + e.Source + ")"
	}
	if e.Evidence != "" {
		s += ": " + e.Evidence
	}
	return s
}

type countRow struct {
	Code  string
	Label model.Label
	N     int
}

type epRow struct {
	E        *model.Endpoint
	TLS      string
	Group    string
	Hybrid   string // "yes" | "no" | ""
	Key      string
	Expires  string
	QS, HNDL string
	Priority string
	Weak     []string
	ViaPath  string
}

type certRow struct {
	Name, Issuer, Key string
	NotAfter          string
	Days              int
	Endpoints         []string
}

type reportData struct {
	Inv          *model.Inventory
	Title        string
	Generated    string
	RuleSources  []classify.Source
	NEndpoints   int
	NAnswered    int
	NCerts       int
	ByQuantum    []countRow
	ByHNDL       []countRow
	ByPriority   []countRow
	Endpoints    []epRow
	Expiring     []certRow
	ExpiryWindow int
	Tree         []*treeNode
	TreeNodes    int
	TreeEdges    int
	Candidates   []model.Node
	Third        []model.Node
	Gaps         []Gap
	Sources      []model.SourceStatus
	Examined     []string
}

// WriteReport writes the single-file HTML report.
func WriteReport(path string, inv *model.Inventory) error {
	rules := classify.Default()
	d := reportData{Inv: inv, Title: "External cryptographic exposure (partial inventory)", ExpiryWindow: 90,
		Generated: inv.Finished.UTC().Format("2006-01-02 15:04 UTC"), NEndpoints: len(inv.Endpoints), NCerts: len(inv.Certificates), Gaps: gaps(inv), Sources: inv.Sources}
	ids := make([]string, 0, len(rules.Sources))
	for id := range rules.Sources {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		d.RuleSources = append(d.RuleSources, rules.Sources[id])
	}
	certs := certByID(inv)
	qs, hn, pr := map[string]int{}, map[string]int{}, map[string]int{}
	exp := map[string]*certRow{}
	for i := range inv.Endpoints {
		e := &inv.Endpoints[i]
		r := epRow{E: e, ViaPath: strings.Join(e.DiscoveredVia, " → ")}
		if e.TLS == nil {
			qs["no-answer"]++
			d.Endpoints = append(d.Endpoints, r)
			continue
		}
		d.NAnswered++
		r.TLS, r.Group = tlsVersion(e.TLS.Version), e.TLS.KeyExchange
		if e.TLS.HybridSupported != nil {
			r.Hybrid = map[bool]string{true: "yes", false: "no"}[*e.TLS.HybridSupported]
		}
		if r.Hybrid == "" && strings.Contains(strings.ToUpper(r.Group), "MLKEM") {
			r.Hybrid = "yes" // the first handshake already negotiated it
		}
		c := leaf(certs, e)
		if c != nil {
			r.Key = c.PublicKeyAlgorithm
			if c.PublicKeyBits > 0 {
				r.Key += fmt.Sprintf(" %d", c.PublicKeyBits)
			}
			r.Expires = c.NotAfter.UTC().Format("2006-01-02")
			days := int(c.NotAfter.Sub(inv.Finished).Hours() / 24)
			if days <= d.ExpiryWindow {
				cr := exp[c.ID]
				if cr == nil {
					cr = &certRow{Name: c.SubjectCN, Issuer: c.IssuerCN, Key: r.Key, NotAfter: r.Expires, Days: days}
					exp[c.ID] = cr
				}
				cr.Endpoints = append(cr.Endpoints, e.Location)
			}
		}
		if f := finding(e, "key-exchange"); f != nil {
			r.QS, r.HNDL = f.QuantumStatus, f.HNDL
			qs[f.QuantumStatus]++
			hn[f.HNDL]++
		} else {
			qs["unknown"]++
		}
		if a := e.Assessment; a != nil {
			r.Priority = a.Priority
			pr[a.Priority]++
			r.Weak = a.ClassicalWeaknesses
		}
		d.Endpoints = append(d.Endpoints, r)
	}
	sort.Slice(d.Endpoints, func(i, j int) bool { return d.Endpoints[i].E.Location < d.Endpoints[j].E.Location })
	d.ByQuantum, d.ByHNDL, d.ByPriority = counts(inv, qs), counts(inv, hn), counts(inv, pr)
	for _, c := range exp {
		sort.Strings(c.Endpoints)
		d.Expiring = append(d.Expiring, *c)
	}
	sort.Slice(d.Expiring, func(i, j int) bool { return d.Expiring[i].Days < d.Expiring[j].Days })
	d.Tree, d.TreeNodes, d.TreeEdges = buildTree(inv)
	d.Candidates = nodesIn(inv, model.Candidate)
	d.Third = nodesIn(inv, model.ThirdParty)

	t, err := template.New("report").Funcs(template.FuncMap{
		"t": func(en, ar string) template.HTML { return pair(en, ar) },
		"L": func(code string) template.HTML {
			if code == "" {
				return ""
			}
			l := label(inv, code)
			return pair(l.EN, l.AR)
		},
		"lab":   func(l model.Label) template.HTML { return pair(l.EN, l.AR) },
		"srcst": sourceStatus,
		"date":  func(tm time.Time) string { return tm.UTC().Format("2006-01-02") },
		"via":   func(id string) string { return foundVia(inv, id) },
		"joinS": strings.Join,
		"deref": func(b *bool) bool { return b != nil && *b },
		"sama":  func() []samaRow { return samaRows },
		"abs": func(n int) int {
			if n < 0 {
				return -n
			}
			return n
		},
		"pct": func(n, total int) int {
			if total == 0 {
				return 0
			}
			return n * 100 / total
		},
	}).Parse(reportTmpl)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, d); err != nil {
		return err
	}
	return writeBytes(path, buf.Bytes())
}

// pair renders both languages; CSS shows the active one. Inputs are escaped.
func pair(en, ar string) template.HTML {
	return template.HTML(`<span class="en" lang="en">` + template.HTMLEscapeString(en) + `</span><span class="ar" lang="ar">` + template.HTMLEscapeString(ar) + `</span>`)
}

func counts(inv *model.Inventory, m map[string]int) []countRow {
	var out []countRow
	for code, n := range m {
		l := model.Label{EN: "No TLS answer", AR: "لا استجابة TLS"}
		if code != "no-answer" {
			l = label(inv, code)
		}
		out = append(out, countRow{Code: code, Label: l, N: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].N != out[j].N {
			return out[i].N > out[j].N
		}
		return out[i].Code < out[j].Code
	})
	return out
}

// samaRow is one row of the plan §1.4 mapping.
type samaRow struct {
	ReqEN, ReqAR     string
	ToolEN, ToolAR   string
	HumanEN, HumanAR string
	WhereEN, WhereAR string
}

var samaRows = []samaRow{
	{"Procedures are accurate and comprehensive", "دقة وشمولية الإجراءات",
		"Method, tool and rule versions, sources that answered, time, hosts unreachable, candidates not confirmed", "المنهجية وإصدارات الأداة والقواعد، المصادر التي أجابت، الوقت، المضيفون غير المتاحين، المرشحون غير المؤكدين",
		"Sign-off; comparison with the CMDB / asset register", "الاعتماد؛ المقارنة مع قاعدة بيانات إدارة التهيئة / سجل الأصول",
		"Procedure and coverage sheet; sections 1 and 9", "ورقة التغطية؛ القسمان 1 و9"},
	{"Identify all cryptographic assets", "حصر جميع الأصول التشفيرية",
		"Certificates, protocols and algorithms found at internet-facing endpoints", "الشهادات والبروتوكولات والخوارزميات في النقاط المكشوفة على الإنترنت",
		"HSMs, payment devices, vendor-run systems (manual sheet)", "وحدات HSM وأجهزة الدفع والأنظمة التي يديرها الموردون (الورقة اليدوية)",
		"Inventory sheet; CBOM JSON", "ورقة الجرد؛ ملف CBOM"},
	{"Data, systems and services associated with the assets", "البيانات والأنظمة والخدمات المرتبطة بالأصول",
		"Hostname, IP, port, hosting party", "اسم المضيف وعنوان IP والمنفذ والجهة المستضيفة",
		"System name, service, data handled, owner", "اسم النظام والخدمة والبيانات المعالجة والمالك",
		"Human columns in the Inventory sheet", "أعمدة الإدخال البشري في ورقة الجرد"},
	{"Classify by sensitivity", "التصنيف حسب الحساسية",
		"Internet-facing or internal", "مكشوف على الإنترنت أو داخلي",
		"Data classification, confidentiality lifetime", "تصنيف البيانات ومدة السرية",
		"Human columns in the Inventory sheet", "أعمدة الإدخال البشري في ورقة الجرد"},
	{"Classify by migration priority", "التصنيف حسب أولوية الانتقال",
		"Provisional priority from published rules (not a score)", "أولوية مبدئية من قواعد منشورة (وليست درجة)",
		"Override with a reason", "التعديل مع ذكر السبب",
		"Priority columns; section 2", "أعمدة الأولوية؛ القسم 2"},
	{"Assess cryptographic resilience of priority assets", "تقييم المرونة التشفيرية للأصول ذات الأولوية",
		"Quantum status, harvest-now-decrypt-later exposure, NIST status, agility indicators", "الحالة الكمية والتعرض لهجوم الحصاد ثم الفك لاحقاً وحالة NIST ومؤشرات المرونة",
		"Whether the platform can be upgraded", "إمكانية ترقية المنصة",
		"Per-asset fields; sections 2 and 3", "حقول كل أصل؛ القسمان 2 و3"},
	{"Constraints and challenges", "القيود والتحديات",
		"Legacy protocol evidence, vendor-terminated TLS", "أدلة على بروتوكولات قديمة، إنهاء TLS لدى مورّد",
		"Vendor roadmap, change windows", "خارطة طريق المورّد ونوافذ التغيير",
		"Human columns in the Inventory sheet", "أعمدة الإدخال البشري في ورقة الجرد"},
	{"Dependencies on third parties", "الاعتماد على أطراف ثالثة",
		"CDN/WAF, certificate authority, mail provider, SaaS hosts, DNS provider, SPF includes", "شبكات CDN وجدران الحماية وجهات إصدار الشهادات ومزوّدو البريد والخدمات السحابية ومزوّدو DNS وSPF",
		"Contract owner, vendor post-quantum roadmap", "مالك العقد وخارطة طريق المورّد للتشفير الكمي",
		"Third parties sheet; section 7", "ورقة الأطراف الثالثة؛ القسم 7"},
	{"Standing governance item (Fourth)", "بند حوكمة دائم (البند الرابع)",
		"Difference since the previous run (later release)", "الفروقات منذ الفحص السابق (إصدار لاحق)",
		"Committee minutes", "محاضر اللجان",
		"Not in this release", "ليس في هذا الإصدار"},
}
