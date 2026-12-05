// Package model holds the Hasr inventory: what was found, how it was found,
// and how it was classified. Every output (JSON, CBOM, workbook, report,
// hosted Worker) is a view of an Inventory; nothing else is shared.
//
// # CycloneDX 1.6 CBOM mapping (plan §4.4)
//
// The CBOM writer should map, one to one:
//
//   - Endpoint            → services[] (bom-ref = Endpoint.ID,
//     endpoints = ["https://Host:Port"]); scope and discovery data go in
//     properties "hasr:scope-state", "hasr:discovered-via",
//     "hasr:observed", "hasr:environment", "hasr:terminated-by".
//   - TLSResult           → components[] type "cryptographic-asset",
//     cryptoProperties.assetType "protocol", protocolProperties
//     {type "tls", version, cipherSuites[{name: Cipher}]}.
//   - TLSResult.KeyExchange and Certificate.PublicKeyAlgorithm /
//     SignatureAlgorithm → cryptographic-asset assetType "algorithm"
//     (bom-ref = AlgorithmID(name)), primitive from Finding.Function
//     ("key-exchange" → "kem" or "key-agree", "signature" → "signature").
//   - Certificate         → cryptographic-asset assetType "certificate"
//     (bom-ref = Certificate.ID), certificateProperties {subjectName,
//     issuerName, notValidBefore, notValidAfter, signatureAlgorithmRef,
//     subjectPublicKeyRef, certificateFormat "X.509"}.
//   - dependencies[]      → Endpoint.ID dependsOn protocol;
//     protocol dependsOn key-exchange algorithm and leaf Certificate.ID.
//   - Assessment          → properties on the endpoint service:
//     "hasr:quantum-status", "hasr:hndl", "hasr:nist-status",
//     "hasr:priority", "hasr:priority-rule", "hasr:classical-weakness",
//     "hasr:agility:<indicator>".
//
// graph.json is Graph as is (plan §5.4). Human columns (owner, data
// classification, …) are not in this model: the workbook merge owns them.
package model

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"time"
)

// SchemaVersion is written into every inventory.json.
const SchemaVersion = "hasr.inventory/v1"

// ScopeState is the scope decision for a graph node (plan §5.3).
type ScopeState string

const (
	InScope    ScopeState = "in-scope"    // probed
	Candidate  ScopeState = "candidate"   // shown with evidence, never probed
	ThirdParty ScopeState = "third-party" // recorded as a dependency, never probed or expanded
	Excluded   ScopeState = "excluded"
)

// NodeType is the kind of graph node.
type NodeType string

const (
	NodeApex   NodeType = "apex"
	NodeHost   NodeType = "host"
	NodeIP     NodeType = "ip"
	NodePrefix NodeType = "prefix" // CIDR, or "AS…" for a candidate network
	NodeVendor NodeType = "vendor" // CDN/WAF terminating TLS for a host
)

// Via says how an edge was discovered.
type Via string

const (
	ViaSeed          Via = "seed"
	ViaTarget        Via = "target"  // --targets file
	ViaPassive       Via = "passive" // subfinder name source (incl. Wayback, Common Crawl)
	ViaCT            Via = "ct"
	ViaSAN           Via = "san"
	ViaCNAME         Via = "cname"
	ViaRedirect      Via = "redirect"
	ViaCSP           Via = "csp"
	ViaMX            Via = "mx"
	ViaCAA           Via = "caa"
	ViaSPF           Via = "spf"
	ViaNS            Via = "ns"
	ViaPTR           Via = "ptr"
	ViaA             Via = "a"
	ViaHistoricalDNS Via = "historical-dns"
	ViaOrg           Via = "organisation"  // cert Subject O, CT org search
	ViaASN           Via = "asn"           // RIPEstat IP → prefix → holder
	ViaSweep         Via = "sweep"         // 443 handshake on an owned-range IP
	ViaTerminatedBy  Via = "terminated-by" // host's TLS ends at this CDN/WAF
)

// Node is one vertex of the discovery graph.
type Node struct {
	ID           string     `json:"id"` // NodeID(Type, Name)
	Type         NodeType   `json:"type"`
	Name         string     `json:"name"`
	State        ScopeState `json:"state"`
	Reason       string     `json:"reason,omitempty"` // label code from rules.yaml, see Inventory.Labels
	Depth        int        `json:"depth"`
	Provider     string     `json:"provider,omitempty"`      // CDN/WAF/cloud/SaaS name
	ProviderKind string     `json:"provider_kind,omitempty"` // cdn | waf | cloud | saas | mail | dns
	Resolves     *bool      `json:"resolves,omitempty"`      // hosts: false = "retired? confirm decommissioned"
	ASN          string     `json:"asn,omitempty"`
	ASHolder     string     `json:"as_holder,omitempty"`
	FirstSeen    time.Time  `json:"first_seen"`
}

// Edge records that From led to To.
type Edge struct {
	From     string    `json:"from"`
	To       string    `json:"to"`
	Via      Via       `json:"via"`
	Source   string    `json:"source,omitempty"`   // e.g. "crtsh", "certspotter", "tls", "dns"
	Evidence string    `json:"evidence,omitempty"` // short human-readable proof
	Time     time.Time `json:"time"`
}

// Graph is graph.json.
type Graph struct {
	Nodes []Node `json:"nodes"`
	Edges []Edge `json:"edges"`
}

// Certificate is an X.509 certificate seen in a handshake or a CT record.
type Certificate struct {
	ID                 string    `json:"id"` // "cert:" + SHA256
	SHA256             string    `json:"sha256"`
	SubjectCN          string    `json:"subject_cn,omitempty"`
	SubjectOrg         []string  `json:"subject_org,omitempty"`
	IssuerCN           string    `json:"issuer_cn,omitempty"`
	IssuerOrg          []string  `json:"issuer_org,omitempty"`
	SANs               []string  `json:"sans,omitempty"`
	Serial             string    `json:"serial,omitempty"`
	NotBefore          time.Time `json:"not_before"`
	NotAfter           time.Time `json:"not_after"`
	PublicKeyAlgorithm string    `json:"public_key_algorithm"` // RSA | ECDSA | Ed25519 | ML-DSA-… | unknown
	PublicKeyBits      int       `json:"public_key_bits,omitempty"`
	SignatureAlgorithm string    `json:"signature_algorithm"` // Go name, e.g. SHA256-RSA, ECDSA-SHA384
	SPKISHA256         string    `json:"spki_sha256,omitempty"`
	SelfSigned         bool      `json:"self_signed,omitempty"`
	Expired            bool      `json:"expired,omitempty"`
}

// TLSResult is one TLS observation.
type TLSResult struct {
	Version     string `json:"version"` // tls10 | tls11 | tls12 | tls13 (tlsx spelling)
	Cipher      string `json:"cipher"`
	KeyExchange string `json:"key_exchange,omitempty"` // negotiated group, e.g. X25519MLKEM768, X25519, CurveP256
	// HybridSupported is the result of the second handshake that offered
	// only X25519MLKEM768 (plan §12.5). nil = not attempted (first handshake
	// already hybrid, or TLS below 1.3).
	HybridSupported *bool    `json:"hybrid_supported,omitempty"`
	Chain           []string `json:"chain,omitempty"` // Certificate.ID, leaf first
	Mode            string   `json:"mode,omitempty"`  // tlsx client: ctls | ztls | openssl
}

// Endpoint is a host:port that was probed.
type Endpoint struct {
	ID            string      `json:"id"`       // StableID("endpoint", Location)
	Location      string      `json:"location"` // host:port, or host:port@ip for a historical IP
	Host          string      `json:"host"`
	IP            string      `json:"ip,omitempty"`
	Port          int         `json:"port"`
	Environment   string      `json:"environment"` // external | internal
	Observed      time.Time   `json:"observed"`
	Error         string      `json:"error,omitempty"` // set when unreachable; TLS is nil then
	TLS           *TLSResult  `json:"tls,omitempty"`
	TerminatedBy  string      `json:"terminated_by,omitempty"` // CDN/WAF in front, if any
	HistoricalIP  bool        `json:"historical_ip,omitempty"`
	DiscoveredVia []string    `json:"discovered_via,omitempty"` // human path, seed first
	Assessment    *Assessment `json:"assessment,omitempty"`
}

// Finding classifies one algorithm used by an endpoint.
type Finding struct {
	Function      string `json:"function"` // key-exchange | signature | protocol
	Algorithm     string `json:"algorithm"`
	QuantumStatus string `json:"quantum_status"` // label code
	HNDL          string `json:"hndl"`           // exposed | protected | not-applicable
	NISTStatus    string `json:"nist_status"`    // label code
	Replacement   string `json:"replacement,omitempty"`
	Rule          string `json:"rule"` // rules.yaml id
}

// Assessment is the classification of an endpoint (plan §7).
type Assessment struct {
	Findings            []Finding       `json:"findings"`
	ClassicalWeaknesses []string        `json:"classical_weaknesses,omitempty"` // label codes
	Agility             map[string]bool `json:"agility"`                        // indicator code → present
	Priority            string          `json:"priority"`                       // P1..P4
	PriorityRule        string          `json:"priority_rule"`                  // rules.yaml id
	PriorityReason      string          `json:"priority_reason"`                // label code
}

// SourceStatus feeds the coverage statement: which sources answered.
type SourceStatus struct {
	Name     string   `json:"name"`
	Kind     string   `json:"kind"` // passive | ct | historical | ripestat | dns | tls | http
	Queries  int      `json:"queries"`
	Answered int      `json:"answered"`
	Failed   int      `json:"failed"`
	Results  int      `json:"results"`
	Skipped  string   `json:"skipped,omitempty"` // why not queried (offline, no key)
	Errors   []string `json:"errors,omitempty"`  // first few
}

// Limits are the crawl bounds actually used.
type Limits struct {
	Depth     int      `json:"depth"`
	MaxHosts  int      `json:"max_hosts"`
	MaxApexes int      `json:"max_apexes"`
	Ports     []int    `json:"ports"`
	Budget    string   `json:"budget,omitempty"`
	Offline   bool     `json:"offline"`
	Sweep     bool     `json:"sweep"`
	CIDRs     []string `json:"cidrs,omitempty"`
}

// Label is a bilingual string.
type Label struct {
	EN string `json:"en"`
	AR string `json:"ar"`
}

// Inventory is inventory.json.
type Inventory struct {
	Schema       string           `json:"schema"`
	Tool         string           `json:"tool"`
	ToolVersion  string           `json:"tool_version"`
	RulesVersion string           `json:"rules_version"`
	Started      time.Time        `json:"started"`
	Finished     time.Time        `json:"finished"`
	Seeds        []string         `json:"seeds"`
	Orgs         []string         `json:"orgs,omitempty"` // legal names supplied or learned from seed certificates
	Limits       Limits           `json:"limits"`
	Sources      []SourceStatus   `json:"sources"`
	Endpoints    []Endpoint       `json:"endpoints"`
	Certificates []Certificate    `json:"certificates"`
	Graph        Graph            `json:"graph"`
	Labels       map[string]Label `json:"labels"` // every code used above → EN/AR text
}

// StableID hashes (asset type, location, fingerprint-or-algorithm) so
// rescans and merges line up (plan §4.4).
func StableID(kind string, parts ...string) string {
	h := sha256.Sum256([]byte(kind + "|" + strings.Join(parts, "|")))
	return kind + ":" + hex.EncodeToString(h[:8])
}

// NodeID is readable and stable: "host:pay.bank.com.sa".
func NodeID(t NodeType, name string) string { return string(t) + ":" + strings.ToLower(name) }

// AlgorithmID is the bom-ref for an algorithm component.
func AlgorithmID(name string) string { return "alg:" + name }
