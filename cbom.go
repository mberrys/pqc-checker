package main

import (
	"crypto/rand"
	"fmt"
	"strings"
)

// toCBOM renders a minimal CycloneDX 1.6 cryptographic bill of materials for
// one host: the protocols, key exchange groups, and certificates observed.
func toCBOM(r *Report) map[string]any {
	var comps []map[string]any
	ref := func(kind, name string) string {
		return fmt.Sprintf("%s:%s:%s", r.Host, kind, strings.ReplaceAll(name, " ", "_"))
	}

	for _, v := range r.TLS.Versions {
		comps = append(comps, map[string]any{
			"type": "cryptographic-asset", "bom-ref": ref("protocol", v), "name": v,
			"cryptoProperties": map[string]any{
				"assetType":          "protocol",
				"protocolProperties": map[string]any{"type": "tls", "version": strings.TrimPrefix(v, "TLS ")},
			},
		})
	}
	for _, g := range r.TLS.Groups {
		name := strings.Fields(g)[0]
		qsl := 0
		if strings.Contains(name, "MLKEM") {
			qsl = 3 // NIST category of ML-KEM-768
		}
		comps = append(comps, map[string]any{
			"type": "cryptographic-asset", "bom-ref": ref("kex", name), "name": name,
			"cryptoProperties": map[string]any{
				"assetType": "algorithm",
				"algorithmProperties": map[string]any{
					"primitive": "kem", "cryptoFunctions": []string{"keygen", "encapsulate", "decapsulate"},
					"nistQuantumSecurityLevel": qsl,
				},
			},
		})
	}
	for _, c := range r.TLS.Certificates {
		comps = append(comps, map[string]any{
			"type": "cryptographic-asset", "bom-ref": ref("cert", c.Subject), "name": c.Subject,
			"cryptoProperties": map[string]any{
				"assetType": "certificate",
				"certificateProperties": map[string]any{
					"subjectName": c.Subject, "issuerName": c.Issuer,
					"notValidAfter":      c.NotAfter.Format("2006-01-02T15:04:05Z"),
					"signatureAlgorithm": c.SigAlgorithm, "subjectPublicKeyAlgorithm": c.KeyAlgorithm,
					"certificateFormat": "X.509",
				},
			},
		})
	}
	for _, k := range r.SSH.KexAlgs {
		qsl := 0
		if strings.Contains(k, "mlkem") || strings.Contains(k, "sntrup") {
			qsl = 1
		}
		comps = append(comps, map[string]any{
			"type": "cryptographic-asset", "bom-ref": ref("ssh-kex", k), "name": k,
			"cryptoProperties": map[string]any{
				"assetType":           "algorithm",
				"algorithmProperties": map[string]any{"primitive": "key-agree", "nistQuantumSecurityLevel": qsl},
			},
		})
	}

	return map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
		"serialNumber": "urn:uuid:" + uuid4(),
		"metadata": map[string]any{
			"timestamp": r.CheckedAt.Format("2006-01-02T15:04:05Z"),
			"tools":     map[string]any{"components": []map[string]any{{"type": "application", "name": "pqc-checker"}}},
			"component": map[string]any{"type": "application", "name": fmt.Sprintf("%s:%d", r.Host, r.Port)},
			"properties": []map[string]string{
				{"name": "pqc-checker:grade", "value": r.Grade},
				{"name": "pqc-checker:score", "value": fmt.Sprint(r.Score)},
			},
		},
		"components": comps,
	}
}

func uuid4() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}
