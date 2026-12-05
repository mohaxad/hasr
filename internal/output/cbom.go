package output

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/google/uuid"

	"github.com/mohaxad/hasr/internal/model"
)

// WriteCBOM writes a CycloneDX 1.6 CBOM (mapping: model package doc, plan §4.4).
func WriteCBOM(path string, inv *model.Inventory) error {
	// cyclonedx-go's EncodeVersion downgrades "cryptographic-asset" to
	// "application" for 1.6 (its supportsComponentType lacks the type), so
	// marshal the model directly; the 1.6 schema test guards the result.
	bom := buildCBOM(inv)
	bom.SpecVersion = cdx.SpecVersion1_6
	b, err := json.MarshalIndent(bom, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

func prop(name, value string) cdx.Property { return cdx.Property{Name: name, Value: value} }

func buildCBOM(inv *model.Inventory) *cdx.BOM {
	bom := cdx.NewBOM()
	bom.SerialNumber = uuid.NewSHA1(uuid.NameSpaceURL, []byte(inv.Started.Format(time.RFC3339Nano)+strings.Join(inv.Seeds, ","))).URN()
	bom.Metadata = &cdx.Metadata{
		Timestamp: inv.Finished.UTC().Format(time.RFC3339),
		Tools: &cdx.ToolsChoice{Components: &[]cdx.Component{{
			Type: cdx.ComponentTypeApplication, Name: inv.Tool, Version: inv.ToolVersion,
		}}},
		Properties: &[]cdx.Property{
			prop("hasr:rules-version", inv.RulesVersion),
			prop("hasr:scope", "external cryptographic exposure (partial inventory)"),
			prop("hasr:seeds", strings.Join(inv.Seeds, ",")),
		},
	}

	var components []cdx.Component
	var services []cdx.Service
	var deps []cdx.Dependency
	algs := map[string]bool{}
	certs := certByID(inv)

	addAlg := func(name string, prim cdx.CryptoPrimitive) string {
		ref := model.AlgorithmID(name)
		if !algs[ref] {
			algs[ref] = true
			components = append(components, cdx.Component{
				BOMRef: ref, Type: cdx.ComponentTypeCryptographicAsset, Name: name,
				CryptoProperties: &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeAlgorithm,
					AlgorithmProperties: &cdx.CryptoAlgorithmProperties{Primitive: prim}},
			})
		}
		return ref
	}
	addedCert := map[string]bool{}
	addCert := func(c *model.Certificate) {
		if addedCert[c.ID] {
			return
		}
		addedCert[c.ID] = true
		name := c.SubjectCN
		if name == "" {
			name = c.SHA256
		}
		pk := c.PublicKeyAlgorithm
		if c.PublicKeyBits > 0 {
			pk = fmt.Sprintf("%s-%d", pk, c.PublicKeyBits)
		}
		pkRef := addAlg(pk, cdx.CryptoPrimitiveSignature)
		sigRef := addAlg(c.SignatureAlgorithm, cdx.CryptoPrimitiveSignature)
		components = append(components, cdx.Component{
			BOMRef: c.ID, Type: cdx.ComponentTypeCryptographicAsset, Name: name,
			CryptoProperties: &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeCertificate,
				CertificateProperties: &cdx.CertificateProperties{
					SubjectName: c.SubjectCN, IssuerName: c.IssuerCN,
					NotValidBefore: c.NotBefore.UTC().Format(time.RFC3339), NotValidAfter: c.NotAfter.UTC().Format(time.RFC3339),
					SignatureAlgorithmRef: cdx.BOMReference(sigRef), SubjectPublicKeyRef: cdx.BOMReference(pkRef),
					CertificateFormat: "X.509",
				}},
			Properties: &[]cdx.Property{prop("hasr:sha256", c.SHA256), prop("hasr:serial", c.Serial)},
		})
		deps = append(deps, cdx.Dependency{Ref: c.ID, Dependencies: &[]string{sigRef, pkRef}})
	}

	for _, e := range inv.Endpoints {
		svc := cdx.Service{
			BOMRef: e.ID, Name: e.Location,
			Endpoints: &[]string{fmt.Sprintf("https://%s:%d", e.Host, e.Port)},
		}
		props := []cdx.Property{
			prop("hasr:scope-state", string(model.InScope)),
			prop("hasr:environment", e.Environment),
			prop("hasr:observed", e.Observed.UTC().Format(time.RFC3339)),
		}
		if len(e.DiscoveredVia) > 0 {
			props = append(props, prop("hasr:discovered-via", strings.Join(e.DiscoveredVia, " → ")))
		}
		if e.TerminatedBy != "" {
			props = append(props, prop("hasr:terminated-by", e.TerminatedBy))
		}
		if e.Error != "" {
			props = append(props, prop("hasr:error", e.Error))
		}
		if a := e.Assessment; a != nil {
			if f := finding(&e, "key-exchange"); f != nil {
				props = append(props, prop("hasr:quantum-status", f.QuantumStatus), prop("hasr:hndl", f.HNDL),
					prop("hasr:nist-status", f.NISTStatus))
			}
			props = append(props, prop("hasr:priority", a.Priority), prop("hasr:priority-rule", a.PriorityRule))
			for _, w := range a.ClassicalWeaknesses {
				props = append(props, prop("hasr:classical-weakness", w))
			}
			keys := make([]string, 0, len(a.Agility))
			for k := range a.Agility {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				props = append(props, prop("hasr:agility:"+k, fmt.Sprint(a.Agility[k])))
			}
		}
		svc.Properties = &props
		services = append(services, svc)

		if e.TLS == nil {
			continue
		}
		protoRef := "proto:" + e.ID
		kex := e.TLS.KeyExchange
		var protoDeps []string
		var algRefs []cdx.BOMReference
		if kex != "" {
			prim := cdx.CryptoPrimitiveKeyAgree
			if u := strings.ToUpper(kex); strings.Contains(u, "MLKEM") || strings.Contains(u, "KYBER") {
				prim = cdx.CryptoPrimitiveKEM
			}
			ref := addAlg(kex, prim)
			protoDeps = append(protoDeps, ref)
			algRefs = append(algRefs, cdx.BOMReference(ref))
		}
		if c := leaf(certs, &e); c != nil {
			addCert(c)
			protoDeps = append(protoDeps, c.ID)
		}
		suite := cdx.CipherSuite{Name: e.TLS.Cipher}
		if len(algRefs) > 0 {
			suite.Algorithms = &algRefs
		}
		protoProps := []cdx.Property{prop("hasr:endpoint", e.ID)}
		components = append(components, cdx.Component{
			BOMRef: protoRef, Type: cdx.ComponentTypeCryptographicAsset, Name: "TLS " + e.Location,
			CryptoProperties: &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeProtocol,
				ProtocolProperties: &cdx.CryptoProtocolProperties{Type: cdx.CryptoProtocolTypeTLS,
					Version: tlsVersion(e.TLS.Version), CipherSuites: &[]cdx.CipherSuite{suite}}},
			Properties: &protoProps,
		})
		deps = append(deps, cdx.Dependency{Ref: e.ID, Dependencies: &[]string{protoRef}},
			cdx.Dependency{Ref: protoRef, Dependencies: &protoDeps})
	}
	bom.Components = &components
	bom.Services = &services
	bom.Dependencies = &deps
	return bom
}

func tlsVersion(v string) string {
	switch v {
	case "tls10":
		return "1.0"
	case "tls11":
		return "1.1"
	case "tls12":
		return "1.2"
	case "tls13":
		return "1.3"
	case "ssl30":
		return "SSL 3.0"
	}
	return v
}
