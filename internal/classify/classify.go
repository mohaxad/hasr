// Package classify evaluates rules.yaml against probed endpoints (plan §7).
// All judgement lives in the YAML; this file only matches names and facts.
package classify

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/mohaxad/hasr/internal/model"
	"github.com/mohaxad/hasr/rules"
)

// Rules is rules.yaml.
type Rules struct {
	Version    string            `yaml:"version"`
	Sources    map[string]Source `yaml:"sources"`
	Algorithms []AlgRule         `yaml:"algorithms"`
	Weaknesses struct {
		LegacyVersions        []string `yaml:"legacy_versions"`
		MinRSABits            int      `yaml:"min_rsa_bits"`
		WeakSignatureContains []string `yaml:"weak_signature_contains"`
		WeakCipherContains    []string `yaml:"weak_cipher_contains"`
		Source                string   `yaml:"source"`
	} `yaml:"weaknesses"`
	Agility struct {
		AutomatedCertMaxDays int      `yaml:"automated_cert_max_days"`
		ACMEIssuerOrgs       []string `yaml:"acme_issuer_orgs"`
		Source               string   `yaml:"source"`
	} `yaml:"agility"`
	Priority []PriorityRule         `yaml:"priority"`
	Labels   map[string]model.Label `yaml:"labels"`
}

// Source is a reference a rule cites.
type Source struct {
	Title string `yaml:"title" json:"title"`
	URL   string `yaml:"url" json:"url"`
	Date  string `yaml:"date" json:"date"`
}

// AlgRule classifies one family of algorithm names.
type AlgRule struct {
	ID            string   `yaml:"id"`
	Function      string   `yaml:"function"` // key-exchange | signature | cipher
	Match         []string `yaml:"match"`
	Codepoints    []int    `yaml:"codepoints"`
	Contains      []string `yaml:"contains"`
	QuantumStatus string   `yaml:"quantum_status"`
	HNDL          string   `yaml:"hndl"`
	NISTStatus    string   `yaml:"nist_status"`
	Replacement   string   `yaml:"replacement"`
	Source        string   `yaml:"source"`
}

// PriorityRule fires when every `when` fact equals the endpoint's fact.
type PriorityRule struct {
	ID       string            `yaml:"id"`
	Priority string            `yaml:"priority"`
	When     map[string]string `yaml:"when"`
	Reason   string            `yaml:"reason"`
}

// Load parses and checks a rule file: every cited source and every code
// must exist, so a report never prints a dangling code.
func Load(b []byte) (*Rules, error) {
	var r Rules
	if err := yaml.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	need := func(code, where string) error {
		if _, ok := r.Labels[code]; !ok {
			return fmt.Errorf("rules: %s uses %q which has no label", where, code)
		}
		return nil
	}
	for _, a := range r.Algorithms {
		if _, ok := r.Sources[a.Source]; !ok {
			return nil, fmt.Errorf("rules: %s cites unknown source %q", a.ID, a.Source)
		}
		for _, c := range []string{a.QuantumStatus, a.HNDL, a.NISTStatus, a.Function} {
			if err := need(c, a.ID); err != nil {
				return nil, err
			}
		}
	}
	for _, p := range r.Priority {
		if err := need(p.Reason, p.ID); err != nil {
			return nil, err
		}
	}
	if len(r.Priority) == 0 || len(r.Priority[len(r.Priority)-1].When) != 0 {
		return nil, fmt.Errorf("rules: last priority rule must have an empty `when` (the default)")
	}
	return &r, nil
}

// Default returns the embedded rules.
func Default() *Rules {
	r, err := Load(rules.YAML)
	if err != nil {
		panic(err) // embedded file is checked by tests
	}
	return r
}

// Classify fills Assessment on every endpoint with a TLS result and copies
// the rules version and labels into the inventory.
func (r *Rules) Classify(inv *model.Inventory) {
	certs := map[string]*model.Certificate{}
	for i := range inv.Certificates {
		certs[inv.Certificates[i].ID] = &inv.Certificates[i]
	}
	leaf := func(e *model.Endpoint) *model.Certificate {
		if e.TLS == nil || len(e.TLS.Chain) == 0 {
			return nil
		}
		return certs[e.TLS.Chain[0]]
	}
	spkiUse := map[string]int{}
	for i := range inv.Endpoints {
		if c := leaf(&inv.Endpoints[i]); c != nil && c.SPKISHA256 != "" {
			spkiUse[c.SPKISHA256]++
		}
	}
	for i := range inv.Endpoints {
		e := &inv.Endpoints[i]
		if e.TLS == nil {
			continue
		}
		c := leaf(e)
		e.Assessment = r.assess(e, c, c != nil && spkiUse[c.SPKISHA256] > 1)
	}
	inv.RulesVersion = r.Version
	if inv.Labels == nil {
		inv.Labels = map[string]model.Label{}
	}
	for k, v := range r.Labels {
		inv.Labels[k] = v
	}
}

func (r *Rules) assess(e *model.Endpoint, leaf *model.Certificate, sharedKey bool) *model.Assessment {
	t := e.TLS
	kex := r.find("key-exchange", kexName(t))
	a := &model.Assessment{Findings: []model.Finding{kex}, Agility: map[string]bool{}}
	if leaf != nil {
		a.Findings = append(a.Findings, r.find("signature", leaf.PublicKeyAlgorithm))
	}
	if t.Cipher != "" {
		a.Findings = append(a.Findings, r.find("cipher", t.Cipher))
	}

	w := r.Weaknesses
	if slices.Contains(w.LegacyVersions, t.Version) {
		a.ClassicalWeaknesses = append(a.ClassicalWeaknesses, "legacy-protocol")
	}
	if containsAny(t.Cipher, w.WeakCipherContains) {
		a.ClassicalWeaknesses = append(a.ClassicalWeaknesses, "weak-cipher")
	}
	if leaf != nil {
		if leaf.PublicKeyAlgorithm == "RSA" && leaf.PublicKeyBits < w.MinRSABits {
			a.ClassicalWeaknesses = append(a.ClassicalWeaknesses, "weak-rsa-key")
		}
		if containsAny(leaf.SignatureAlgorithm, w.WeakSignatureContains) {
			a.ClassicalWeaknesses = append(a.ClassicalWeaknesses, "weak-signature-hash")
		}
		if leaf.Expired {
			a.ClassicalWeaknesses = append(a.ClassicalWeaknesses, "expired-certificate")
		}
		if leaf.SelfSigned {
			a.ClassicalWeaknesses = append(a.ClassicalWeaknesses, "self-signed-certificate")
		}
	}

	hybrid := kex.QuantumStatus == "pq-hybrid" || kex.QuantumStatus == "post-quantum" || (t.HybridSupported != nil && *t.HybridSupported)
	a.Agility["tls13"] = t.Version == "tls13"
	a.Agility["hybrid-offered"] = hybrid
	a.Agility["legacy-protocol-negotiated"] = slices.Contains(w.LegacyVersions, t.Version)
	a.Agility["shared-key"] = sharedKey
	a.Agility["third-party-terminated"] = e.TerminatedBy != ""
	if leaf != nil {
		days := leaf.NotAfter.Sub(leaf.NotBefore).Hours() / 24
		acme := false
		for _, o := range leaf.IssuerOrg {
			acme = acme || slices.Contains(r.Agility.ACMEIssuerOrgs, o)
		}
		a.Agility["automated-certificate"] = acme || days <= float64(r.Agility.AutomatedCertMaxDays)
	}

	facts := map[string]string{
		"kex_vulnerable":          strconv.FormatBool(kex.QuantumStatus == "quantum-vulnerable"),
		"below_tls13":             strconv.FormatBool(t.Version != "tls13"),
		"environment":             e.Environment,
		"third_party_terminated":  strconv.FormatBool(e.TerminatedBy != ""),
		"long_lived_confidential": "false", // human input, supplied by the workbook merge
	}
	for _, p := range r.Priority {
		if matches(p.When, facts) {
			a.Priority, a.PriorityRule, a.PriorityReason = p.Priority, p.ID, p.Reason
			break
		}
	}
	return a
}

// find returns the first rule for function matching name, or an "unknown"
// finding so gaps are visible rather than silently dropped.
func (r *Rules) find(function, name string) model.Finding {
	for _, a := range r.Algorithms {
		if a.Function != function || !a.matches(name) {
			continue
		}
		return model.Finding{Function: function, Algorithm: name, QuantumStatus: a.QuantumStatus, HNDL: a.HNDL,
			NISTStatus: a.NISTStatus, Replacement: a.Replacement, Rule: a.ID}
	}
	if name == "" {
		name = "unknown"
	}
	return model.Finding{Function: function, Algorithm: name, QuantumStatus: "unknown", HNDL: "unknown", NISTStatus: "unknown", Rule: "none"}
}

func (a AlgRule) matches(name string) bool {
	if name == "" {
		return false
	}
	for _, m := range a.Match {
		if strings.EqualFold(m, name) {
			return true
		}
	}
	// Go prints groups it cannot name as "CurveID(4588)".
	if n, ok := strings.CutPrefix(name, "CurveID("); ok {
		if cp, err := strconv.Atoi(strings.TrimSuffix(n, ")")); err == nil && slices.Contains(a.Codepoints, cp) {
			return true
		}
	}
	return containsAny(name, a.Contains)
}

// kexName is the negotiated group, or for TLS ≤ 1.2 results without one
// (zcrypto/openssl fallback) the key exchange named in the cipher suite.
func kexName(t *model.TLSResult) string {
	if t.KeyExchange != "" {
		return t.KeyExchange
	}
	c := strings.ToUpper(t.Cipher)
	switch {
	case strings.Contains(c, "ECDHE"):
		return "ECDHE"
	case strings.Contains(c, "_DHE_"):
		return "DHE"
	case strings.HasPrefix(c, "TLS_RSA_"):
		return "RSA"
	}
	return ""
}

func matches(when, facts map[string]string) bool {
	for k, v := range when {
		if facts[k] != v {
			return false
		}
	}
	return true
}

func containsAny(s string, subs []string) bool {
	s = strings.ToUpper(s)
	for _, x := range subs {
		if strings.Contains(s, strings.ToUpper(x)) {
			return true
		}
	}
	return false
}
