package main

import (
	"fmt"
	"strings"
	"time"
)

// grade turns raw results into findings and an A–F score.
//
// Two lenses are applied:
//   - Quantum readiness (what most buyers need now): TLS 1.3, hybrid PQC key
//     exchange, no legacy protocols, PQC key exchange on SSH.
//   - CNSA 2.0 / CNSA 1.0 (what the NSA advisory checks for national security
//     systems): flagged as warnings, lightly weighted, so ordinary commercial
//     sites are not failed for using P-256 or RSA-2048.
func grade(r *Report) {
	add := func(f Finding) { r.Findings = append(r.Findings, f) }
	t := r.TLS

	if !t.Reachable {
		add(Finding{Area: "tls", Severity: SevFail, Title: "Could not complete a TLS handshake",
			Detail: t.Error, Penalty: 100})
	} else {
		// Protocol versions.
		if contains(t.Versions, "TLS 1.3") {
			add(Finding{Area: "tls", Severity: SevPass, Title: "TLS 1.3 supported",
				Detail: "TLS 1.3 is required for post-quantum key exchange."})
		} else {
			add(Finding{Area: "tls", Severity: SevFail, ID: "tls13", Title: "TLS 1.3 not supported",
				Detail: "Post-quantum hybrid key exchange only exists in TLS 1.3. The NSA advisory (step 2) asks for TLS 1.3 on every TLS service.",
				Fix:    "Upgrade the server or load balancer and enable TLS 1.3.", Penalty: 40})
		}
		var legacy []string
		for _, v := range []string{"TLS 1.0", "TLS 1.1"} {
			if contains(t.Versions, v) {
				legacy = append(legacy, v)
			}
		}
		if len(legacy) > 0 {
			add(Finding{Area: "tls", Severity: SevFail, ID: "legacy-tls", Title: "Legacy protocols enabled: " + strings.Join(legacy, ", "),
				Detail: "These versions are deprecated and have no path to post-quantum security.",
				Fix:    "Disable TLS 1.0 and 1.1.", Penalty: 20})
		}

		// Key exchange.
		if t.HybridPQC {
			add(Finding{Area: "tls", Severity: SevPass, Title: "Hybrid post-quantum key exchange supported",
				Detail: "The server accepts X25519MLKEM768, which protects traffic recorded today from future quantum decryption."})
			add(Finding{Area: "tls", Severity: SevInfo, Title: "CNSA 2.0 target is ML-KEM-1024",
				Detail: "For national security systems, CNSA 2.0 specifies ML-KEM-1024 (for example the SecP384r1MLKEM1024 hybrid in RFC 10024). X25519MLKEM768 is the widely deployed commercial hybrid."})
		} else if contains(t.Versions, "TLS 1.3") {
			add(Finding{Area: "tls", Severity: SevFail, ID: "no-pqc-kex", Title: "No post-quantum key exchange",
				Detail: "Traffic to this server can be recorded now and decrypted later by a quantum computer (\"harvest now, decrypt later\").",
				Fix:    "Enable the X25519MLKEM768 hybrid group (OpenSSL 3.5+, BoringSSL, Go 1.24+, nginx/Caddy on those libraries, or a CDN that offers PQC).", Penalty: 25})
		}
		var nonCNSA []string
		for _, g := range t.Groups {
			if g == "X25519" || g == "P-256" {
				nonCNSA = append(nonCNSA, g)
			}
		}
		if len(nonCNSA) > 0 {
			add(Finding{Area: "tls", Severity: SevWarn, ID: "non-cnsa-groups", Title: "Key exchange groups outside CNSA: " + strings.Join(nonCNSA, ", "),
				Detail: "The NSA advisory flags elliptic curves other than P-384 or P-521. Usually fine for commercial use, but listed for an inventory.",
				Fix:    "For national security systems, restrict groups to P-384 and PQC hybrids.", Penalty: 3})
		}
		if len(t.weakTLS12Suites) > 0 {
			add(Finding{Area: "tls", Severity: SevWarn, ID: "weak-suites", Title: fmt.Sprintf("%d weak TLS 1.2 cipher suites accepted", len(t.weakTLS12Suites)),
				Detail: "Suites without forward secrecy or with legacy ciphers: " + strings.Join(t.weakTLS12Suites, ", "),
				Fix:    "Allow only ECDHE suites with AES-GCM or ChaCha20.", Penalty: 8})
		}

		// Certificates.
		if !t.ChainValid {
			add(Finding{Area: "cert", Severity: SevFail, ID: "bad-chain", Title: "Certificate chain does not validate",
				Detail: t.ChainError, Fix: "Install a valid certificate chain for this hostname.", Penalty: 10})
		}
		for _, c := range t.Certificates {
			role := "Intermediate"
			if c.IsLeaf {
				role = "Server"
			}
			sev, pen, note := certKeyVerdict(c.KeyAlgorithm)
			add(Finding{Area: "cert", Severity: sev, ID: "cert-key", Title: fmt.Sprintf("%s certificate key: %s", role, c.KeyAlgorithm),
				Detail: fmt.Sprintf("%s (issued to %q by %q). %s", c.SigAlgorithm, c.Subject, c.Issuer, note),
				Fix:    certFix(sev), Penalty: pen})
			if strings.Contains(c.SigAlgorithm, "SHA1") || strings.Contains(c.SigAlgorithm, "MD5") {
				add(Finding{Area: "cert", Severity: SevFail, ID: "broken-hash", Title: role + " certificate signed with a broken hash",
					Detail: c.SigAlgorithm, Fix: "Reissue the certificate.", Penalty: 20})
			}
			if c.IsLeaf && time.Until(c.NotAfter) < 0 {
				add(Finding{Area: "cert", Severity: SevFail, ID: "expired", Title: "Server certificate expired",
					Detail: "Expired " + c.NotAfter.Format("2 Jan 2006"), Penalty: 10})
			}
		}
		add(Finding{Area: "cert", Severity: SevInfo, Title: "Post-quantum certificates are not yet issued by public CAs",
			Detail: "No browser-trusted CA issues ML-DSA certificates yet. The advisory (steps 3 and 4) asks you to track which teams own each certificate so they can be reissued when PQC certificates arrive."})
	}

	// SSH.
	s := r.SSH
	if s.Checked {
		switch {
		case !s.Reachable:
			add(Finding{Area: "ssh", Severity: SevInfo, Title: "SSH not reachable", Detail: s.Error})
		case len(s.PQKex) > 0:
			add(Finding{Area: "ssh", Severity: SevPass, Title: "SSH offers post-quantum key exchange",
				Detail: strings.Join(s.PQKex, ", ")})
		default:
			add(Finding{Area: "ssh", Severity: SevFail, ID: "ssh-no-pqc", Title: "SSH has no post-quantum key exchange",
				Detail: "Server: " + s.Banner,
				Fix:    "Upgrade to OpenSSH 9.9 or later, which offers mlkem768x25519-sha256 by default from 10.0.", Penalty: 15})
		}
		var weak []string
		for _, k := range append(append([]string{}, s.KexAlgs...), s.HostKeyAlgs...) {
			if k == "diffie-hellman-group1-sha1" || k == "diffie-hellman-group14-sha1" || k == "diffie-hellman-group-exchange-sha1" || k == "ssh-dss" {
				weak = append(weak, k)
			}
		}
		if len(weak) > 0 {
			add(Finding{Area: "ssh", Severity: SevWarn, ID: "ssh-weak", Title: "SSH offers deprecated algorithms",
				Detail: strings.Join(weak, ", "), Fix: "Remove SHA-1 key exchange and DSA host keys.", Penalty: 10})
		}
	}

	enrich(r.Findings)

	score := 100
	for _, f := range r.Findings {
		score -= f.Penalty
	}
	if score < 0 {
		score = 0
	}
	r.Score = score
	switch {
	case score >= 90:
		r.Grade = "A"
	case score >= 80:
		r.Grade = "B"
	case score >= 70:
		r.Grade = "C"
	case score >= 60:
		r.Grade = "D"
	default:
		r.Grade = "F"
	}
	r.Summary = summary(r)
}

func certKeyVerdict(k string) (sev string, penalty int, note string) {
	switch {
	case k == "ECDSA P-384" || k == "ECDSA P-521":
		return SevPass, 0, "Approved in CNSA 1.0. Still quantum-vulnerable, so plan a move to ML-DSA."
	case strings.HasPrefix(k, "RSA-"):
		var bits int
		fmt.Sscanf(k, "RSA-%d", &bits)
		if bits < 2048 {
			return SevFail, 30, "Too short to be secure today."
		}
		if bits < 3072 {
			return SevWarn, 3, "Below the RSA-3072 minimum in CNSA 1.0 and quantum-vulnerable. Common and acceptable commercially for now."
		}
		return SevPass, 0, "Meets CNSA 1.0 size. Still quantum-vulnerable, so plan a move to ML-DSA."
	case k == "ECDSA P-256" || k == "Ed25519":
		return SevWarn, 3, "Not approved in CNSA 1.0 or 2.0 and quantum-vulnerable. Common and acceptable commercially for now."
	default:
		return SevWarn, 5, "Unrecognised key type; review manually."
	}
}

func certFix(sev string) string {
	if sev == SevPass {
		return ""
	}
	return "For national security systems, reissue with ECDSA P-384 or RSA-3072+ now, and ML-DSA-87 when your CA supports it."
}

func summary(r *Report) string {
	if !r.TLS.Reachable {
		return "We could not connect to this host over TLS."
	}
	switch {
	case r.TLS.HybridPQC && r.Grade == "A":
		return "This host already uses post-quantum key exchange. Remaining items are certificate and CNSA details."
	case r.TLS.HybridPQC:
		return "Post-quantum key exchange is on, but other items need attention."
	case contains(r.TLS.Versions, "TLS 1.3"):
		return "TLS 1.3 is on, but there is no post-quantum key exchange yet. This is usually a configuration or library upgrade."
	default:
		return "This host needs a TLS 1.3 upgrade before post-quantum key exchange is possible."
	}
}
