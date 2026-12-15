package main

import (
	"testing"
	"time"
)

// goodHost is a host that does everything the grader asks for except CNSA details.
func goodHost() *Report {
	return &Report{TLS: TLSResult{
		Reachable:  true,
		Versions:   []string{"TLS 1.2", "TLS 1.3"},
		Groups:     []string{"X25519MLKEM768", "P-384"},
		HybridPQC:  true,
		ChainValid: true,
		Certificates: []CertInfo{
			{KeyAlgorithm: "ECDSA P-384", SigAlgorithm: "ECDSA-SHA384", NotAfter: time.Now().Add(90 * 24 * time.Hour), IsLeaf: true},
		},
	}}
}

func hasFinding(r *Report, id string) bool {
	for _, f := range r.Findings {
		if f.ID == id {
			return true
		}
	}
	return false
}

func TestGradeHybridPQCHostGetsA(t *testing.T) {
	r := goodHost()
	grade(r)
	if r.Score != 100 || r.Grade != "A" {
		t.Fatalf("score %d grade %s, want 100 A; findings %+v", r.Score, r.Grade, r.Findings)
	}
	if r.Summary == "" {
		t.Fatal("no summary")
	}
}

func TestGradeTLS13WithoutPQC(t *testing.T) {
	r := goodHost()
	r.TLS.HybridPQC = false
	r.TLS.Groups = []string{"X25519", "P-256"}
	r.TLS.Certificates[0].KeyAlgorithm = "RSA-2048"
	grade(r)
	// 25 (no PQC kex) + 3 (non-CNSA groups) + 3 (RSA-2048 leaf)
	if r.Score != 69 || r.Grade != "D" {
		t.Fatalf("score %d grade %s, want 69 D", r.Score, r.Grade)
	}
	for _, id := range []string{"no-pqc-kex", "non-cnsa-groups", "cert-key"} {
		if !hasFinding(r, id) {
			t.Errorf("missing finding %s", id)
		}
	}
}

func TestGradeNoTLS13DoesNotAlsoChargeForPQC(t *testing.T) {
	r := goodHost()
	r.TLS.Versions = []string{"TLS 1.0", "TLS 1.2"}
	r.TLS.HybridPQC = false
	r.TLS.Groups = nil
	grade(r)
	if !hasFinding(r, "tls13") || !hasFinding(r, "legacy-tls") {
		t.Fatalf("want tls13 and legacy-tls findings, got %+v", r.Findings)
	}
	if hasFinding(r, "no-pqc-kex") {
		t.Fatal("no-pqc-kex should only be charged when TLS 1.3 is on")
	}
	if r.Score != 40 || r.Grade != "F" { // 100 - 40 - 20
		t.Fatalf("score %d grade %s, want 40 F", r.Score, r.Grade)
	}
}

func TestGradeUnreachableIsZero(t *testing.T) {
	r := &Report{TLS: TLSResult{Reachable: false, Error: "refused"}}
	grade(r)
	if r.Score != 0 || r.Grade != "F" {
		t.Fatalf("score %d grade %s, want 0 F", r.Score, r.Grade)
	}
	if r.Summary != "We could not connect to this host over TLS." {
		t.Fatalf("summary %q", r.Summary)
	}
}

func TestGradeCertificateProblems(t *testing.T) {
	r := goodHost()
	r.TLS.ChainValid = false
	r.TLS.Certificates[0].SigAlgorithm = "SHA1-RSA"
	r.TLS.Certificates[0].NotAfter = time.Now().Add(-time.Hour)
	grade(r)
	for _, id := range []string{"bad-chain", "broken-hash", "expired"} {
		if !hasFinding(r, id) {
			t.Errorf("missing finding %s", id)
		}
	}
}

func TestGradeSSH(t *testing.T) {
	r := goodHost()
	r.SSH = SSHResult{Checked: true, Reachable: true, Banner: "SSH-2.0-OpenSSH_8.9",
		KexAlgs: []string{"curve25519-sha256", "diffie-hellman-group14-sha1"}, HostKeyAlgs: []string{"ssh-dss"}}
	grade(r)
	if !hasFinding(r, "ssh-no-pqc") || !hasFinding(r, "ssh-weak") {
		t.Fatalf("want ssh-no-pqc and ssh-weak, got %+v", r.Findings)
	}

	r = goodHost()
	r.SSH = SSHResult{Checked: true, Reachable: true, PQKex: []string{"mlkem768x25519-sha256"}}
	grade(r)
	if hasFinding(r, "ssh-no-pqc") || r.Score != 100 {
		t.Fatalf("PQC SSH should pass, score %d", r.Score)
	}
}

func TestGradeNeverBelowZero(t *testing.T) {
	r := goodHost()
	r.TLS.Versions = []string{"TLS 1.0", "TLS 1.1", "TLS 1.2"}
	r.TLS.HybridPQC = false
	r.TLS.ChainValid = false
	r.TLS.Certificates = []CertInfo{
		{KeyAlgorithm: "RSA-1024", SigAlgorithm: "MD5-RSA", NotAfter: time.Now().Add(-time.Hour), IsLeaf: true},
		{KeyAlgorithm: "RSA-1024", SigAlgorithm: "SHA1-RSA"},
	}
	grade(r)
	if r.Score != 0 || r.Grade != "F" {
		t.Fatalf("score %d grade %s, want 0 F", r.Score, r.Grade)
	}
}

func TestCertKeyVerdict(t *testing.T) {
	cases := []struct {
		key     string
		sev     string
		penalty int
	}{
		{"ECDSA P-384", SevPass, 0},
		{"ECDSA P-521", SevPass, 0},
		{"RSA-4096", SevPass, 0},
		{"RSA-3072", SevPass, 0},
		{"RSA-2048", SevWarn, 3},
		{"RSA-1024", SevFail, 30},
		{"ECDSA P-256", SevWarn, 3},
		{"Ed25519", SevWarn, 3},
		{"ML-DSA-65", SevWarn, 5},
	}
	for _, c := range cases {
		sev, pen, note := certKeyVerdict(c.key)
		if sev != c.sev || pen != c.penalty || note == "" {
			t.Errorf("%s: got %s %d %q, want %s %d", c.key, sev, pen, note, c.sev, c.penalty)
		}
	}
}

func TestEnrichFillsGuidanceForActionableFindings(t *testing.T) {
	r := goodHost()
	r.TLS.HybridPQC = false
	grade(r)
	for _, f := range r.Findings {
		if f.ID == "no-pqc-kex" && f.Why == "" && len(f.Steps) == 0 {
			t.Fatal("no-pqc-kex has no guide entry")
		}
	}
}
