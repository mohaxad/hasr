package output

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/xuri/excelize/v2"

	"github.com/mohaxad/hasr/internal/model"
)

// Sheet names (Arabic after the English; every sheet is right-to-left).
const (
	shInventory  = "Inventory الجرد"
	shThird      = "Third parties الأطراف الثالثة"
	shCandidates = "Candidates المرشحون"
	shManual     = "Manual assets الأصول اليدوية"
	shCoverage   = "Coverage التغطية"
	shGaps       = "Known gaps الثغرات"
)

const maxDropRows = 1000

// col is one workbook column. human columns are typed in by people and
// survive a rescan through --previous (matched on sheet, row id, header).
type col struct {
	en, ar string
	human  bool
	width  float64
	drop   []string
}

func (c col) header() string { return c.en + "\n" + c.ar }

type sheet struct {
	name string
	cols []col
	rows [][]string
}

func h(en, ar string, w float64) col { return col{en: en, ar: ar, width: w} }
func hu(en, ar string, w float64, drop ...string) col {
	return col{en: en, ar: ar, human: true, width: w, drop: drop}
}

const seenHeader = "Seen in last scan\nظهر في آخر فحص"

var seenCol = h("Seen in last scan", "ظهر في آخر فحص", 12)

var (
	dropClass  = []string{"Public / عام", "Internal / داخلي", "Confidential / سري", "Secret / سري للغاية"}
	dropSens   = []string{"Low / منخفضة", "Medium / متوسطة", "High / عالية", "Critical / حرجة"}
	dropPrio   = []string{"P1", "P2", "P3", "P4"}
	dropStatus = []string{"Not started / لم يبدأ", "Planned / مخطط", "In progress / قيد التنفيذ", "Done / منجز", "Accepted risk / مخاطرة مقبولة"}
	dropYesNo  = []string{"Yes / نعم", "No / لا"}
	dropDecide = []string{"Confirm in scope / تأكيد ضمن النطاق", "Reject / رفض", "Pending / معلّق"}
	dropAssets = []string{"HSM", "Payment HSM / وحدة تشفير الدفع", "ATM / POS", "SWIFT", "mada / SARIE", "Core banking / الأنظمة المصرفية", "Database encryption / تشفير قواعد البيانات", "Disk encryption / تشفير الأقراص", "Backup / نسخ احتياطي", "VPN", "Wi-Fi", "S/MIME", "Code signing / توقيع الشيفرة", "SaaS", "Other / أخرى"}
	dropQS     = []string{"Quantum-vulnerable / معرّض", "Post-quantum hybrid / هجين مقاوم", "Post-quantum / مقاوم", "Not quantum-vulnerable / غير معرّض", "Unknown / غير معروف"}
)

var inventoryCols = []col{
	h("Asset ID", "معرّف الأصل", 20), seenCol,
	h("Asset type", "نوع الأصل", 14), h("Location (host:port)", "الموقع (مضيف:منفذ)", 28), h("IP address", "عنوان IP", 16),
	h("Environment", "البيئة", 12), h("Protocol / version", "البروتوكول / الإصدار", 14), h("Cipher suite", "حزمة التشفير", 28),
	h("Key exchange (negotiated group)", "تبادل المفاتيح (المجموعة المتفاوض عليها)", 22), h("Hybrid post-quantum group accepted", "قبول المجموعة الهجينة", 14),
	h("Certificate subject", "موضوع الشهادة", 26), h("Certificate issuer", "جهة إصدار الشهادة", 24), h("Valid until", "صالحة حتى", 12),
	h("Public key", "المفتاح العام", 14), h("Signature algorithm", "خوارزمية التوقيع", 16), h("Certificate serial", "الرقم التسلسلي", 20), h("Key fingerprint (SPKI SHA-256)", "بصمة المفتاح", 24),
	h("Quantum status (key exchange)", "الحالة الكمية (تبادل المفاتيح)", 28), h("Harvest-now-decrypt-later exposure", "التعرض لهجوم الحصاد ثم الفك لاحقاً", 30),
	h("NIST IR 8547 status", "حالة NIST IR 8547", 16), h("Suggested replacement", "البديل المقترح", 24), h("Certificate signature status", "حالة توقيع الشهادة", 28),
	h("Classical weaknesses", "نقاط الضعف التقليدية", 28), h("Agility indicators", "مؤشرات المرونة التشفيرية", 34), h("Third party involved", "الطرف الثالث", 16),
	h("Provisional priority", "الأولوية المبدئية", 12), h("Priority reason", "سبب الأولوية", 34), h("Discovered via", "طريقة الاكتشاف", 40), h("Observed (UTC)", "وقت الرصد", 20), h("Error / unreachable", "خطأ / غير متاح", 24),
	hu("System / service", "النظام / الخدمة", 22), hu("Data handled", "البيانات المعالجة", 22), hu("Data classification", "تصنيف البيانات", 16, dropClass...),
	hu("Confidentiality lifetime (years)", "مدة السرية (سنوات)", 14), hu("Business owner", "مالك الأعمال", 18), hu("Technical owner", "المالك التقني", 18),
	hu("Sensitivity", "الحساسية", 12, dropSens...), hu("Priority override", "تعديل الأولوية", 12, dropPrio...), hu("Override reason", "سبب التعديل", 24),
	hu("Constraints / challenges", "القيود / التحديات", 26), hu("Vendor dependency", "الاعتماد على مورّد", 18), hu("Vendor roadmap", "خارطة طريق المورّد", 22),
	hu("Planned action", "الإجراء المخطط", 24), hu("Target date", "التاريخ المستهدف", 14), hu("Status", "الحالة", 16, dropStatus...), hu("Notes", "ملاحظات", 30),
}

var thirdCols = []col{
	h("Node ID", "معرّف العقدة", 22), seenCol, h("Name", "الاسم", 30), h("Kind", "النوع", 12), h("Provider", "المزوّد", 18),
	h("Why a third party", "سبب اعتباره طرفاً ثالثاً", 40), h("Endpoints relying on it", "نقاط تعتمد عليه", 14), h("Found via", "طريقة الاكتشاف", 40),
	hu("Contract owner", "مالك العقد", 18), hu("Vendor post-quantum roadmap", "خارطة طريق المورّد للتشفير الكمي", 28), hu("Questionnaire sent", "أُرسل الاستبيان", 14, dropYesNo...), hu("Notes", "ملاحظات", 30),
}

var candCols = []col{
	h("Node ID", "معرّف العقدة", 22), seenCol, h("Name", "الاسم", 30), h("Type", "النوع", 10),
	h("Why a candidate", "سبب الترشيح", 44), h("Evidence / found via", "الدليل / طريقة الاكتشاف", 50), h("Depth", "العمق", 8),
	hu("Decision", "القرار", 22, dropDecide...), hu("Decided by", "صاحب القرار", 18), hu("Notes", "ملاحظات", 30),
}

var manualCols = []col{
	hu("Asset ID (yours)", "معرّف الأصل (من عندك)", 18), hu("Asset type", "نوع الأصل", 26, dropAssets...), hu("Name", "الاسم", 24), hu("Location", "الموقع", 24),
	hu("Algorithm / parameters", "الخوارزمية / المعاملات", 24), hu("Function", "الوظيفة", 16), hu("Protocol", "البروتوكول", 14), hu("Key lifetime (years)", "عمر المفتاح (سنوات)", 12),
	hu("Quantum status", "الحالة الكمية", 26, dropQS...), hu("System / service", "النظام / الخدمة", 20), hu("Data handled", "البيانات المعالجة", 20),
	hu("Data classification", "تصنيف البيانات", 16, dropClass...), hu("Confidentiality lifetime (years)", "مدة السرية (سنوات)", 14),
	hu("Business owner", "مالك الأعمال", 16), hu("Technical owner", "المالك التقني", 16), hu("Vendor", "المورّد", 16), hu("Vendor roadmap", "خارطة طريق المورّد", 20),
	hu("Priority", "الأولوية", 10, dropPrio...), hu("Planned action", "الإجراء المخطط", 22), hu("Target date", "التاريخ المستهدف", 14), hu("Status", "الحالة", 16, dropStatus...), hu("Notes", "ملاحظات", 30),
}

var gapCols = []col{
	h("Gap ID", "معرّف", 16), seenCol, h("Not examined / not answered (English)", "لم يُفحص / لم يُجَب (إنجليزي)", 60), h("غير مفحوص (عربي)", "Arabic", 60),
	hu("Mitigation or accepted by", "المعالجة أو القبول", 30), hu("Owner", "المسؤول", 18), hu("Target date", "التاريخ المستهدف", 14), hu("Notes", "ملاحظات", 30),
}

// Sign-off rows on the coverage sheet; human-entered.
var signoff = []string{
	"Prepared by\nأعدّه", "Reviewed by\nراجعه", "Review date\nتاريخ المراجعة",
	"Compared with CMDB / asset register\nقورن مع سجل الأصول", "Sign-off notes\nملاحظات الاعتماد",
}

// prevData is a previous workbook, indexed for merging.
type prevData struct {
	sheets  map[string]prevSheet
	signoff map[string]string
}

type prevSheet struct {
	headers []string
	rows    [][]string
}

func readPrevious(path string) (*prevData, error) {
	f, err := excelize.OpenFile(path)
	if err != nil {
		return nil, fmt.Errorf("previous workbook: %w", err)
	}
	defer f.Close()
	p := &prevData{sheets: map[string]prevSheet{}, signoff: map[string]string{}}
	for _, name := range []string{shInventory, shThird, shCandidates, shManual, shGaps} {
		rows, err := f.GetRows(name)
		if err != nil || len(rows) == 0 {
			continue // sheet absent in an older workbook: nothing to carry
		}
		p.sheets[name] = prevSheet{headers: rows[0], rows: rows[1:]}
	}
	if rows, err := f.GetRows(shCoverage); err == nil {
		for _, r := range rows {
			if len(r) >= 2 {
				p.signoff[r[0]] = r[1]
			}
		}
	}
	return p, nil
}

// merge copies human cells from the previous sheet into s by (id, header),
// then appends previous rows no longer found that carry human input (marked
// "no" in the seen column) and, for the manual sheet, every previous row.
func (p *prevData) merge(s *sheet) {
	if p == nil {
		return
	}
	ps, ok := p.sheets[s.name]
	if !ok {
		return
	}
	idx := map[string]int{} // previous header → column
	for i, hd := range ps.headers {
		idx[hd] = i
	}
	cell := func(r []string, header string) string {
		if i, ok := idx[header]; ok && i < len(r) {
			return r[i]
		}
		return ""
	}
	if s.name == shManual {
		s.rows = nil
		for _, r := range ps.rows {
			row := make([]string, len(s.cols))
			for i, c := range s.cols {
				row[i] = cell(r, c.header())
			}
			s.rows = append(s.rows, row)
		}
		return
	}
	prevByID := map[string][]string{}
	for _, r := range ps.rows {
		if len(r) > 0 && r[0] != "" {
			prevByID[r[0]] = r
		}
	}
	seen := map[string]bool{}
	for _, row := range s.rows {
		seen[row[0]] = true
		if pr, ok := prevByID[row[0]]; ok {
			for i, c := range s.cols {
				if c.human {
					row[i] = cell(pr, c.header())
				}
			}
		}
	}
	var orphans []string
	for id := range prevByID {
		if !seen[id] {
			orphans = append(orphans, id)
		}
	}
	sort.Strings(orphans)
	for _, id := range orphans {
		pr := prevByID[id]
		row := make([]string, len(s.cols))
		any := false
		for i, c := range s.cols {
			row[i] = cell(pr, c.header())
			any = any || (c.human && row[i] != "")
		}
		if !any {
			continue
		}
		row[1] = "No / لا"
		s.rows = append(s.rows, row)
	}
}

func bilingualYes(b bool) string {
	if b {
		return "Yes / نعم"
	}
	return "No / لا"
}

func buildInventory(inv *model.Inventory) sheet {
	certs := certByID(inv)
	s := sheet{name: shInventory, cols: inventoryCols}
	eps := append([]model.Endpoint(nil), inv.Endpoints...)
	sort.Slice(eps, func(i, j int) bool { return eps[i].Location < eps[j].Location })
	for _, e := range eps {
		r := make([]string, len(s.cols))
		set := func(header string, v string) {
			for i, c := range s.cols {
				if c.en == header {
					r[i] = v
					return
				}
			}
			panic("no column " + header)
		}
		set("Asset ID", e.ID)
		set("Seen in last scan", "Yes / نعم")
		set("Asset type", "TLS endpoint")
		set("Location (host:port)", e.Location)
		set("IP address", e.IP)
		set("Environment", e.Environment)
		set("Third party involved", e.TerminatedBy)
		set("Discovered via", strings.Join(e.DiscoveredVia, " → "))
		set("Observed (UTC)", e.Observed.UTC().Format(time.RFC3339))
		set("Error / unreachable", e.Error)
		if t := e.TLS; t != nil {
			set("Protocol / version", "TLS "+tlsVersion(t.Version))
			set("Cipher suite", t.Cipher)
			set("Key exchange (negotiated group)", t.KeyExchange)
			if t.HybridSupported != nil {
				set("Hybrid post-quantum group accepted", bilingualYes(*t.HybridSupported))
			}
		}
		if c := leaf(certs, &e); c != nil {
			set("Certificate subject", c.SubjectCN)
			set("Certificate issuer", c.IssuerCN)
			set("Valid until", c.NotAfter.UTC().Format("2006-01-02"))
			pk := c.PublicKeyAlgorithm
			if c.PublicKeyBits > 0 {
				pk += fmt.Sprintf("-%d", c.PublicKeyBits)
			}
			set("Public key", pk)
			set("Signature algorithm", c.SignatureAlgorithm)
			set("Certificate serial", c.Serial)
			set("Key fingerprint (SPKI SHA-256)", c.SPKISHA256)
		}
		if a := e.Assessment; a != nil {
			if f := finding(&e, "key-exchange"); f != nil {
				set("Quantum status (key exchange)", bi(inv, f.QuantumStatus))
				set("Harvest-now-decrypt-later exposure", bi(inv, f.HNDL))
				set("NIST IR 8547 status", bi(inv, f.NISTStatus))
				set("Suggested replacement", f.Replacement)
			}
			if f := finding(&e, "signature"); f != nil {
				set("Certificate signature status", bi(inv, f.QuantumStatus))
			}
			var w, ag []string
			for _, c := range a.ClassicalWeaknesses {
				w = append(w, bi(inv, c))
			}
			for k, v := range a.Agility {
				if v {
					ag = append(ag, bi(inv, k))
				}
			}
			sort.Strings(ag)
			set("Classical weaknesses", strings.Join(w, "; "))
			set("Agility indicators", strings.Join(ag, "; "))
			set("Provisional priority", a.Priority)
			set("Priority reason", bi(inv, a.PriorityReason))
		}
		s.rows = append(s.rows, r)
	}
	return s
}

func buildThird(inv *model.Inventory) sheet {
	s := sheet{name: shThird, cols: thirdCols}
	relying := map[string]int{}
	for _, e := range inv.Endpoints {
		if e.TerminatedBy != "" {
			relying[e.TerminatedBy]++
		}
	}
	for _, n := range nodesIn(inv, model.ThirdParty) {
		count := ""
		if c := relying[n.Provider]; n.Provider != "" && c > 0 {
			count = fmt.Sprint(c)
		}
		s.rows = append(s.rows, []string{n.ID, "Yes / نعم", n.Name, n.ProviderKind, n.Provider, bi(inv, n.Reason), count, foundVia(inv, n.ID), "", "", "", ""})
	}
	return s
}

func buildCandidates(inv *model.Inventory) sheet {
	s := sheet{name: shCandidates, cols: candCols}
	for _, n := range nodesIn(inv, model.Candidate) {
		s.rows = append(s.rows, []string{n.ID, "Yes / نعم", n.Name, string(n.Type), bi(inv, n.Reason), foundVia(inv, n.ID), fmt.Sprint(n.Depth), "", "", ""})
	}
	return s
}

func buildGaps(inv *model.Inventory) sheet {
	s := sheet{name: shGaps, cols: gapCols}
	for _, g := range gaps(inv) {
		s.rows = append(s.rows, []string{g.ID, "Yes / نعم", g.EN, g.AR, "", "", "", ""})
	}
	return s
}

// sourceStatus is the coverage verdict for one source.
func sourceStatus(s model.SourceStatus) model.Label {
	switch {
	case s.Skipped != "":
		return model.Label{EN: "Skipped: " + s.Skipped, AR: "تم تخطيه: " + s.Skipped}
	case s.Queries > 0 && s.Answered == 0:
		return model.Label{EN: "Did not answer", AR: "لم يُجب"}
	case s.Answered < s.Queries:
		return model.Label{EN: "Partly answered", AR: "أجاب جزئياً"}
	}
	return model.Label{EN: "Answered", AR: "أجاب"}
}

// WriteXLSX writes the six-sheet workbook; previous (optional) is an
// earlier workbook whose human columns are merged in.
func WriteXLSX(path string, inv *model.Inventory, previous string) error {
	var prev *prevData
	if previous != "" {
		var err error
		if prev, err = readPrevious(previous); err != nil {
			return err
		}
	}
	manual := sheet{name: shManual, cols: manualCols}
	sheets := []sheet{buildInventory(inv), buildThird(inv), buildCandidates(inv), manual}
	for i := range sheets {
		prev.merge(&sheets[i])
	}
	gs := buildGaps(inv)
	prev.merge(&gs)

	f := excelize.NewFile()
	defer f.Close()
	f.SetSheetName("Sheet1", sheets[0].name)
	for _, s := range sheets[1:] {
		if _, err := f.NewSheet(s.name); err != nil {
			return err
		}
	}
	if _, err := f.NewSheet(shCoverage); err != nil {
		return err
	}
	if _, err := f.NewSheet(shGaps); err != nil {
		return err
	}
	st, err := newStyles(f)
	if err != nil {
		return err
	}
	for _, s := range append(sheets, gs) {
		if err := writeTable(f, s, st); err != nil {
			return err
		}
	}
	if err := writeCoverage(f, inv, prev, st); err != nil {
		return err
	}
	rtl := true
	for _, n := range f.GetSheetList() {
		if err := f.SetSheetView(n, 0, &excelize.ViewOptions{RightToLeft: &rtl}); err != nil {
			return err
		}
	}
	f.SetActiveSheet(0)
	return f.SaveAs(path)
}

type styles struct{ head, headHuman, body, bodyHuman, title, key int }

func newStyles(f *excelize.File) (styles, error) {
	var s styles
	var err error
	border := []excelize.Border{{Type: "left", Color: "D0D5DD", Style: 1}, {Type: "right", Color: "D0D5DD", Style: 1}, {Type: "top", Color: "D0D5DD", Style: 1}, {Type: "bottom", Color: "D0D5DD", Style: 1}}
	al := &excelize.Alignment{Vertical: "top", WrapText: true}
	mk := func(st *excelize.Style) int {
		if err != nil {
			return 0
		}
		var id int
		id, err = f.NewStyle(st)
		return id
	}
	hdrAl := &excelize.Alignment{Horizontal: "center", Vertical: "center", WrapText: true}
	s.head = mk(&excelize.Style{Font: &excelize.Font{Bold: true, Color: "FFFFFF", Size: 10}, Fill: excelize.Fill{Type: "pattern", Pattern: 1, Color: []string{"1F3A5F"}}, Alignment: hdrAl, Border: border})
	s.headHuman = mk(&excelize.Style{Font: &excelize.Font{Bold: true, Color: "3B2F00", Size: 10}, Fill: excelize.Fill{Type: "pattern", Pattern: 1, Color: []string{"F2D675"}}, Alignment: hdrAl, Border: border})
	s.body = mk(&excelize.Style{Alignment: al, Border: border, Font: &excelize.Font{Size: 10}})
	s.bodyHuman = mk(&excelize.Style{Alignment: al, Border: border, Font: &excelize.Font{Size: 10}, Fill: excelize.Fill{Type: "pattern", Pattern: 1, Color: []string{"FFF8E1"}}})
	s.title = mk(&excelize.Style{Font: &excelize.Font{Bold: true, Size: 14, Color: "1F3A5F"}, Alignment: &excelize.Alignment{WrapText: true, Vertical: "center"}})
	s.key = mk(&excelize.Style{Font: &excelize.Font{Bold: true, Size: 10}, Alignment: al, Border: border, Fill: excelize.Fill{Type: "pattern", Pattern: 1, Color: []string{"EEF2F7"}}})
	return s, err
}

func writeTable(f *excelize.File, s sheet, st styles) error {
	for ci, c := range s.cols {
		name, _ := excelize.ColumnNumberToName(ci + 1)
		cell := name + "1"
		hs := st.head
		bs := st.body
		if c.human {
			hs, bs = st.headHuman, st.bodyHuman
		}
		if err := f.SetCellStr(s.name, cell, c.header()); err != nil {
			return err
		}
		if err := f.SetCellStyle(s.name, cell, cell, hs); err != nil {
			return err
		}
		if err := f.SetColWidth(s.name, name, name, c.width); err != nil {
			return err
		}
		if err := f.SetColStyle(s.name, name, bs); err != nil {
			return err
		}
		if len(c.drop) > 0 {
			dv := excelize.NewDataValidation(true)
			dv.SetSqref(fmt.Sprintf("%s2:%s%d", name, name, maxDropRows))
			if err := dv.SetDropList(c.drop); err != nil {
				return err
			}
			dv.ShowErrorMessage = false // free text stays allowed; the list is a convenience
			if err := f.AddDataValidation(s.name, dv); err != nil {
				return err
			}
		}
	}
	for ri, row := range s.rows {
		for ci, v := range row {
			if v == "" {
				continue
			}
			cell, _ := excelize.CoordinatesToCellName(ci+1, ri+2)
			if err := f.SetCellStr(s.name, cell, v); err != nil {
				return err
			}
		}
	}
	last, _ := excelize.ColumnNumberToName(len(s.cols))
	if err := f.SetRowHeight(s.name, 1, 48); err != nil {
		return err
	}
	if err := f.AutoFilter(s.name, "A1:"+last+"1", nil); err != nil {
		return err
	}
	return f.SetPanes(s.name, &excelize.Panes{Freeze: true, YSplit: 1, TopLeftCell: "A2", ActivePane: "bottomLeft",
		Selection: []excelize.Selection{{SQRef: "A2", ActiveCell: "A2", Pane: "bottomLeft"}}})
}

func writeCoverage(f *excelize.File, inv *model.Inventory, prev *prevData, st styles) error {
	n := shCoverage
	f.SetColWidth(n, "A", "A", 38)
	f.SetColWidth(n, "B", "B", 46)
	f.SetColWidth(n, "C", "G", 12)
	f.SetColWidth(n, "H", "H", 60)
	row := 1
	put := func(k, v string, keyStyle, valStyle int) {
		a, _ := excelize.CoordinatesToCellName(1, row)
		b, _ := excelize.CoordinatesToCellName(2, row)
		f.SetCellStr(n, a, k)
		f.SetCellStyle(n, a, a, keyStyle)
		if v != "" || valStyle != 0 {
			f.SetCellStr(n, b, v)
			f.SetCellStyle(n, b, b, valStyle)
		}
		row++
	}
	put("External cryptographic exposure (partial inventory)\nالتعرض التشفيري الخارجي (جرد جزئي)", "", st.title, 0)
	f.SetRowHeight(n, 1, 40)
	row++
	hosts, unreach := 0, 0
	for _, e := range inv.Endpoints {
		hosts++
		if e.TLS == nil {
			unreach++
		}
	}
	cand := len(nodesIn(inv, model.Candidate))
	third := len(nodesIn(inv, model.ThirdParty))
	l := inv.Limits
	rows := [][2]string{
		{"Tool\nالأداة", inv.Tool + " " + inv.ToolVersion},
		{"Rules version\nإصدار القواعد", inv.RulesVersion},
		{"Started (UTC)\nبدأ", inv.Started.UTC().Format(time.RFC3339)},
		{"Finished (UTC)\nانتهى", inv.Finished.UTC().Format(time.RFC3339)},
		{"Seeds\nنقاط البداية", strings.Join(inv.Seeds, ", ")},
		{"Organisations\nالمنظمات", strings.Join(inv.Orgs, ", ")},
		{"Depth / max hosts / max domains\nالعمق / أقصى مضيفين / أقصى نطاقات", fmt.Sprintf("%d / %d / %d", l.Depth, l.MaxHosts, l.MaxApexes)},
		{"Ports\nالمنافذ", joinInts(l.Ports)},
		{"Budget\nالميزانية الزمنية", l.Budget},
		{"Offline / sweep\nدون اتصال / مسح", fmt.Sprintf("%v / %v", l.Offline, l.Sweep)},
		{"Endpoints probed\nنقاط فُحصت", fmt.Sprint(hosts)},
		{"Endpoints that did not answer TLS\nنقاط لم تستجب", fmt.Sprint(unreach)},
		{"Candidates to confirm\nمرشحون للتأكيد", fmt.Sprint(cand)},
		{"Third parties recorded\nأطراف ثالثة مسجلة", fmt.Sprint(third)},
	}
	for _, r := range rows {
		put(r[0], r[1], st.key, st.body)
	}
	row++
	heads := []string{"Source\nالمصدر", "Kind\nالنوع", "Queries\nاستعلامات", "Answered\nأجاب", "Failed\nفشل", "Results\nنتائج", "Status\nالحالة", "Errors\nأخطاء"}
	for i, hd := range heads {
		c, _ := excelize.CoordinatesToCellName(i+1, row)
		f.SetCellStr(n, c, hd)
		f.SetCellStyle(n, c, c, st.head)
	}
	f.SetRowHeight(n, row, 32)
	row++
	for _, s := range inv.Sources {
		sl := sourceStatus(s)
		errs := strings.Join(s.Errors, "; ")
		vals := []any{s.Name, s.Kind, s.Queries, s.Answered, s.Failed, s.Results, sl.EN + " / " + sl.AR, errs}
		for i, v := range vals {
			c, _ := excelize.CoordinatesToCellName(i+1, row)
			f.SetCellValue(n, c, v)
			f.SetCellStyle(n, c, c, st.body)
		}
		row++
	}
	row++
	for _, k := range signoff {
		put(k, prev.signoffValue(k), st.key, st.bodyHuman)
	}
	return nil
}

func (p *prevData) signoffValue(k string) string {
	if p == nil {
		return ""
	}
	return p.signoff[k]
}
