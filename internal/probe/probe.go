// Package probe performs the TLS handshakes (via ProjectDiscovery tlsx) and
// turns certificates into model.Certificate.
package probe

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/tlsx/pkg/tlsx"
	"github.com/projectdiscovery/tlsx/pkg/tlsx/clients"

	"github.com/mohaxad/hasr/internal/model"
)

// HybridGroup is the group offered alone in the second handshake.
const HybridGroup = "X25519MLKEM768"

// Prober holds two tlsx services: a normal handshake (auto: Go TLS, then
// zcrypto, then openssl for legacy servers) and one offering only the hybrid
// group. At most two handshakes per host:port (plan §5.3).
type Prober struct {
	main, hybrid *tlsx.Service
}

// New builds a Prober. timeout is per handshake. dialer, when set, makes
// every TCP connection (discover.GuardDialer refuses non-public addresses).
func New(timeout time.Duration, dialer *net.Dialer) (*Prober, error) {
	secs := max(int(timeout.Seconds()), 1)
	var fd *fastdialer.Dialer // nil: tlsx builds its default
	if dialer != nil {
		o := fastdialer.DefaultOptions
		o.Dialer = dialer
		var err error
		if fd, err = fastdialer.NewDialer(o); err != nil {
			return nil, err
		}
	}
	main, err := tlsx.New(&clients.Options{ScanMode: "auto", Timeout: secs, Retries: 1, Cert: true, TLSChain: true, Fastdialer: fd})
	if err != nil {
		return nil, err
	}
	hybrid, err := tlsx.New(&clients.Options{ScanMode: "ctls", Timeout: secs, Retries: 1, TLSGroups: []string{HybridGroup}, Fastdialer: fd})
	if err != nil {
		return nil, err
	}
	return &Prober{main: main, hybrid: hybrid}, nil
}

// Probe handshakes with host (SNI) at ip:port. host may be empty for a bare
// IP; ip may be empty to let tlsx resolve host.
func (p *Prober) Probe(host, ip string, port int) (*model.TLSResult, []model.Certificate, error) {
	r, err := p.main.Connect(host, ip, strconv.Itoa(port))
	if err != nil {
		return nil, nil, err
	}
	if r == nil || !r.ProbeStatus && r.Version == "" {
		return nil, nil, errors.New("no TLS response")
	}
	res := &model.TLSResult{Version: r.Version, Cipher: r.Cipher, KeyExchange: r.KeyExchange, Mode: r.TLSConnection}

	// Second, restricted handshake only when it can change the answer:
	// TLS 1.3 (hybrids are 1.3-only) and a classical group was chosen.
	if r.Version == "tls13" && !IsHybrid(r.KeyExchange) {
		_, herr := p.hybrid.Connect(host, r.IP, strconv.Itoa(port))
		ok := herr == nil
		res.HybridSupported = &ok
	}

	var certs []model.Certificate
	all := append([]*clients.CertificateResponse{r.CertificateResponse}, r.Chain...)
	for _, cr := range all {
		if cr == nil || cr.Certificate == "" {
			continue
		}
		c, err := FromPEM(cr.Certificate)
		if err != nil {
			continue
		}
		certs = append(certs, c)
		res.Chain = append(res.Chain, c.ID)
	}
	return res, certs, nil
}

// IsHybrid reports whether a negotiated group name is post-quantum (hybrid
// or pure ML-KEM). The authoritative table is rules.yaml; this is only used
// to decide whether the second handshake is worth making.
func IsHybrid(group string) bool {
	g := strings.ToUpper(group)
	return strings.Contains(g, "MLKEM") || strings.Contains(g, "KYBER")
}

// FromPEM parses one PEM certificate.
func FromPEM(s string) (model.Certificate, error) {
	b, _ := pem.Decode([]byte(s))
	if b == nil {
		return model.Certificate{}, errors.New("no PEM block")
	}
	return FromDER(b.Bytes)
}

// FromDER parses one DER certificate (also used for CT records).
func FromDER(der []byte) (model.Certificate, error) {
	x, err := x509.ParseCertificate(der)
	if err != nil {
		return model.Certificate{}, err
	}
	return FromX509(x), nil
}

// FromX509 converts a parsed certificate.
func FromX509(x *x509.Certificate) model.Certificate {
	fp := sha256.Sum256(x.Raw)
	spki := sha256.Sum256(x.RawSubjectPublicKeyInfo)
	alg, bits := keyInfo(x)
	c := model.Certificate{
		SHA256:             hex.EncodeToString(fp[:]),
		SubjectCN:          x.Subject.CommonName,
		SubjectOrg:         x.Subject.Organization,
		IssuerCN:           x.Issuer.CommonName,
		IssuerOrg:          x.Issuer.Organization,
		SANs:               x.DNSNames,
		Serial:             x.SerialNumber.Text(16),
		NotBefore:          x.NotBefore.UTC(),
		NotAfter:           x.NotAfter.UTC(),
		PublicKeyAlgorithm: alg,
		PublicKeyBits:      bits,
		SignatureAlgorithm: x.SignatureAlgorithm.String(),
		SPKISHA256:         hex.EncodeToString(spki[:]),
		SelfSigned:         x.CheckSignatureFrom(x) == nil && x.Subject.String() == x.Issuer.String(),
		Expired:            time.Now().After(x.NotAfter),
	}
	for _, ip := range x.IPAddresses {
		c.SANs = append(c.SANs, ip.String())
	}
	c.ID = "cert:" + c.SHA256
	return c
}

func keyInfo(x *x509.Certificate) (string, int) {
	switch k := x.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	}
	if a := x.PublicKeyAlgorithm.String(); a != "" && a != "0" {
		return a, 0 // Go knows the OID name (e.g. ML-DSA in newer releases)
	}
	return "unknown", 0
}
