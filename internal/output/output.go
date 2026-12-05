package output

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mohaxad/hasr/internal/model"
)

// Options tune WriteAllWith.
type Options struct {
	// Previous is an earlier inventory.xlsx. Its human-entered columns are
	// carried into the new workbook, keyed by stable asset id.
	Previous string
}

// WriteAll writes inventory.json, graph.json, inventory.cbom.json,
// inventory.xlsx and report.html into dir.
func WriteAll(dir string, inv *model.Inventory) error { return WriteAllWith(dir, inv, Options{}) }

// WriteAllWith is WriteAll with options.
func WriteAllWith(dir string, inv *model.Inventory, o Options) error {
	if err := WriteJSON(dir, inv); err != nil {
		return err
	}
	if err := WriteCBOM(filepath.Join(dir, "inventory.cbom.json"), inv); err != nil {
		return fmt.Errorf("cbom: %w", err)
	}
	if err := WriteXLSX(filepath.Join(dir, "inventory.xlsx"), inv, o.Previous); err != nil {
		return fmt.Errorf("xlsx: %w", err)
	}
	if err := WriteReport(filepath.Join(dir, "report.html"), inv); err != nil {
		return fmt.Errorf("report: %w", err)
	}
	return nil
}

// label returns the bilingual text for a code, falling back to the code.
func label(inv *model.Inventory, code string) model.Label {
	if l, ok := inv.Labels[code]; ok {
		if l.EN == "" {
			l.EN = code
		}
		if l.AR == "" {
			l.AR = l.EN
		}
		return l
	}
	return model.Label{EN: code, AR: code}
}

// bi is "English / العربية" for spreadsheet cells; "" stays "".
func bi(inv *model.Inventory, code string) string {
	if code == "" {
		return ""
	}
	l := label(inv, code)
	return l.EN + " / " + l.AR
}

func finding(e *model.Endpoint, function string) *model.Finding {
	if e.Assessment == nil {
		return nil
	}
	for i := range e.Assessment.Findings {
		if e.Assessment.Findings[i].Function == function {
			return &e.Assessment.Findings[i]
		}
	}
	return nil
}

func certByID(inv *model.Inventory) map[string]*model.Certificate {
	m := make(map[string]*model.Certificate, len(inv.Certificates))
	for i := range inv.Certificates {
		m[inv.Certificates[i].ID] = &inv.Certificates[i]
	}
	return m
}

func leaf(m map[string]*model.Certificate, e *model.Endpoint) *model.Certificate {
	if e.TLS == nil || len(e.TLS.Chain) == 0 {
		return nil
	}
	return m[e.TLS.Chain[0]]
}

func nodesIn(inv *model.Inventory, st model.ScopeState) []model.Node {
	var out []model.Node
	for _, n := range inv.Graph.Nodes {
		if n.State == st {
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// firstEdge is the edge that first led to node id (graph order).
func firstEdge(inv *model.Inventory, id string) (model.Edge, bool) {
	for _, e := range inv.Graph.Edges {
		if e.To == id {
			return e, true
		}
	}
	return model.Edge{}, false
}

func nodeName(inv *model.Inventory, id string) string {
	for _, n := range inv.Graph.Nodes {
		if n.ID == id {
			return n.Name
		}
	}
	return id
}

// foundVia is a one-line "parent via source: evidence" for a node.
func foundVia(inv *model.Inventory, id string) string {
	e, ok := firstEdge(inv, id)
	if !ok {
		return ""
	}
	s := nodeName(inv, e.From) + " → " + string(e.Via)
	if e.Source != "" {
		s += " (" + e.Source + ")"
	}
	if e.Evidence != "" {
		s += ": " + e.Evidence
	}
	return s
}

// Gap is one thing the run did not examine or could not answer.
type Gap struct {
	ID     string
	EN, AR string
	Detail string
}

// gaps lists what this run did not cover: fixed limits of an external scan
// plus whatever this run could not do (plan §1.4, §12.1).
func gaps(inv *model.Inventory) []Gap {
	g := []Gap{
		{ID: "internal", EN: "Internal systems (not reachable from the internet) were not examined.", AR: "لم تُفحص الأنظمة الداخلية (غير المتاحة من الإنترنت)."},
		{ID: "hsm", EN: "HSMs, payment devices, ATMs/POS, SWIFT, mada/SARIE links, core banking, database and disk encryption, backups, VPN, Wi-Fi, S/MIME and code signing were not examined; record them in the Manual assets sheet.", AR: "لم تُفحص وحدات HSM وأجهزة الدفع وأجهزة الصراف ونقاط البيع وSWIFT وروابط مدى وسريع والأنظمة المصرفية الأساسية وتشفير قواعد البيانات والأقراص والنسخ الاحتياطية وVPN وWi-Fi وS/MIME وتوقيع الشيفرة؛ سجّلها في ورقة الأصول اليدوية."},
		{ID: "code", EN: "Source code, files, keystores and container images were not examined.", AR: "لم تُفحص الشيفرة المصدرية والملفات ومخازن المفاتيح وصور الحاويات."},
		{ID: "vendors", EN: "Third-party and vendor-run systems were recorded as dependencies only, never probed.", AR: "سُجّلت أنظمة الأطراف الثالثة والموردين كاعتماديات فقط ولم تُفحص."},
		{ID: "ports", EN: fmt.Sprintf("Only TLS on port(s) %s was probed; other protocols (SSH, STARTTLS mail, IPsec) were not.", joinInts(inv.Limits.Ports)), AR: fmt.Sprintf("فُحص TLS على المنفذ %s فقط؛ لم تُفحص بروتوكولات أخرى (SSH وSTARTTLS للبريد وIPsec).", joinInts(inv.Limits.Ports))},
		{ID: "vantage", EN: "One handshake per address from one vantage point at one time; geo-blocking, WAF rules and load balancers can change the result. A CDN-fronted host shows the CDN edge, not the origin behind it.", AR: "مصافحة واحدة لكل عنوان من موقع واحد في وقت واحد؛ قد يغيّر الحجب الجغرافي وقواعد جدار الحماية وموازنات الحمل النتيجة. المضيف خلف شبكة CDN يظهر حافة الشبكة لا الخادم الأصلي."},
	}
	unreach, retired, cand := 0, 0, 0
	for _, e := range inv.Endpoints {
		if e.TLS == nil {
			unreach++
		}
	}
	for _, n := range inv.Graph.Nodes {
		switch {
		case n.State == model.Candidate:
			cand++
		case n.Type == model.NodeHost && n.State == model.InScope && n.Resolves != nil && !*n.Resolves:
			retired++
		}
	}
	if unreach > 0 {
		g = append(g, Gap{ID: "unreachable", EN: fmt.Sprintf("%d endpoint(s) did not answer TLS. Unreachable does not mean absent.", unreach), AR: fmt.Sprintf("%d نقطة لم تستجب لـ TLS. عدم الوصول لا يعني الغياب.", unreach)})
	}
	if retired > 0 {
		g = append(g, Gap{ID: "retired", EN: fmt.Sprintf("%d name(s) found in public records no longer resolve; confirm they are decommissioned.", retired), AR: fmt.Sprintf("%d اسماً وُجد في السجلات العامة لم يعد يُحل؛ يرجى تأكيد إيقافه.", retired)})
	}
	if cand > 0 {
		g = append(g, Gap{ID: "candidates", EN: fmt.Sprintf("%d candidate(s) were found with evidence but not probed until confirmed.", cand), AR: fmt.Sprintf("%d مرشحاً وُجد مع الدليل ولم يُفحص حتى يُؤكَّد.", cand)})
	}
	for _, s := range inv.Sources {
		switch {
		case s.Skipped != "":
			g = append(g, Gap{ID: "source:" + s.Name, EN: fmt.Sprintf("Source %s was skipped: %s.", s.Name, s.Skipped), AR: fmt.Sprintf("تم تخطي المصدر %s: %s.", s.Name, s.Skipped)})
		case s.Queries > 0 && s.Answered < s.Queries:
			g = append(g, Gap{ID: "source:" + s.Name, EN: fmt.Sprintf("Source %s answered %d of %d queries.", s.Name, s.Answered, s.Queries), AR: fmt.Sprintf("أجاب المصدر %s على %d من %d استعلاماً.", s.Name, s.Answered, s.Queries)})
		}
	}
	if inv.Limits.Offline {
		g = append(g, Gap{ID: "offline", EN: "Offline run: no third-party lookups (CT, passive DNS, RIPEstat).", AR: "تشغيل دون اتصال: لا استعلامات لدى أطراف خارجية (CT وDNS السلبي وRIPEstat)."})
	}
	return g
}

func joinInts(v []int) string {
	s := make([]string, len(v))
	for i, n := range v {
		s[i] = fmt.Sprint(n)
	}
	return strings.Join(s, ", ")
}

func writeBytes(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}
