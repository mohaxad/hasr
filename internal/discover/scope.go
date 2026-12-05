package discover

import (
	"net"
	"strings"
	"unicode"

	"golang.org/x/net/publicsuffix"

	"github.com/mohaxad/hasr/internal/model"
)

// multiTenant marks certificates that serve many unrelated customers
// (plan §5.3 shared-certificate rule). Matched case-insensitively against
// subject CN/O and issuer CN/O. Maintained list: add CDNs as they show up.
var multiTenant = []string{
	"cloudflare", "akamai", "incapsula", "imperva", "fastly", "cloudfront",
	"amazon cloudfront", "azurefd", "azureedge", "azure front door", "edgekey", "edgesuite",
}

// normHost lowercases, strips a trailing dot and a leading wildcard, and
// rejects anything that is not a plausible DNS name.
func normHost(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimSuffix(s, ".")
	s = strings.TrimPrefix(s, "*.")
	if s == "" || !strings.Contains(s, ".") || net.ParseIP(s) != nil {
		return ""
	}
	for _, r := range s {
		if !(r == '-' || r == '.' || r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r)) {
			return ""
		}
	}
	return s
}

// apexOf is the registrable domain (eTLD+1, ICANN or private section).
func apexOf(host string) string {
	a, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return ""
	}
	return a
}

// privateSuffix returns the PSL private suffix a host sits under
// (e.g. "azurewebsites.net"), meaning it is a tenant on someone's platform.
func privateSuffix(host string) string {
	s, icann := publicsuffix.PublicSuffix(host)
	if icann || !strings.Contains(s, ".") {
		return ""
	}
	return s
}

// under reports whether host is apex or a subdomain of it.
func under(host, apex string) bool {
	return host == apex || strings.HasSuffix(host, "."+apex)
}

// normOrg makes organisation names comparable: case, punctuation and
// common legal suffixes are dropped. "The Saudi National Bank, JSC" and
// "SAUDI NATIONAL BANK" compare equal.
func normOrg(s string) string {
	// RIPEstat holders look like "HANDLE-AS - Org Name"; keep the name.
	if i := strings.Index(s, " - "); i >= 0 {
		s = s[i+3:]
	}
	f := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	drop := map[string]bool{"the": true, "inc": true, "llc": true, "ltd": true, "limited": true, "co": true,
		"company": true, "corp": true, "corporation": true, "jsc": true, "cjsc": true, "plc": true, "sa": true, "s": true, "a": true}
	var out []string
	for _, w := range f {
		if !drop[w] {
			out = append(out, w)
		}
	}
	return strings.Join(out, " ")
}

// sharedCert applies the shared-certificate rule: true means do NOT expand
// this certificate's SANs. orgMatch says the subject O is the institution's.
func sharedCert(c model.Certificate, servedByCDN, orgMatch bool) bool {
	if servedByCDN && !orgMatch {
		return true
	}
	fields := strings.ToLower(strings.Join(append(append([]string{c.SubjectCN, c.IssuerCN}, c.SubjectOrg...), c.IssuerOrg...), " "))
	for _, p := range multiTenant {
		if strings.Contains(fields, p) {
			return true
		}
	}
	apexes := map[string]bool{}
	for _, s := range c.SANs {
		if h := normHost(s); h != "" {
			apexes[apexOf(h)] = true
		}
	}
	return len(apexes) > 3 && !orgMatch
}

func isPrivateIP(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && (ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast())
}
