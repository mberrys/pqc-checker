package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// Severity of a finding.
const (
	SevPass = "pass"
	SevInfo = "info"
	SevWarn = "warn"
	SevFail = "fail"
)

type Finding struct {
	ID       string `json:"id,omitempty"`
	Area     string `json:"area"`     // tls, cert, ssh
	Severity string `json:"severity"` // pass, info, warn, fail
	Title    string `json:"title"`
	Detail   string `json:"detail"`
	Fix      string `json:"fix,omitempty"`
	Penalty  int    `json:"-"`

	// Filled from guide.go for findings that need action.
	Why      string   `json:"why,omitempty"`
	Steps    []string `json:"steps,omitempty"`
	Advisory string   `json:"advisory,omitempty"`
}

type CertInfo struct {
	Subject      string    `json:"subject"`
	Issuer       string    `json:"issuer"`
	KeyAlgorithm string    `json:"key_algorithm"` // e.g. "RSA-2048", "ECDSA P-256"
	SigAlgorithm string    `json:"signature_algorithm"`
	NotAfter     time.Time `json:"not_after"`
	IsLeaf       bool      `json:"is_leaf"`
}

type TLSResult struct {
	Reachable       bool       `json:"reachable"`
	Error           string     `json:"error,omitempty"`
	Versions        []string   `json:"versions_supported"`
	Groups          []string   `json:"tls13_groups_supported"`
	HybridPQC       bool       `json:"hybrid_pqc"`
	ChainValid      bool       `json:"chain_valid"`
	ChainError      string     `json:"chain_error,omitempty"`
	Certificates    []CertInfo `json:"certificates"`
	TLS12Suites     []string   `json:"tls12_cipher_suites,omitempty"`
	weakTLS12Suites []string
}

type SSHResult struct {
	Checked     bool     `json:"checked"`
	Reachable   bool     `json:"reachable"`
	Error       string   `json:"error,omitempty"`
	Banner      string   `json:"banner,omitempty"`
	KexAlgs     []string `json:"kex_algorithms,omitempty"`
	HostKeyAlgs []string `json:"host_key_algorithms,omitempty"`
	PQKex       []string `json:"pq_kex,omitempty"`
}

type Report struct {
	Host      string    `json:"host"`
	Port      int       `json:"port"`
	IP        string    `json:"ip"`
	CheckedAt time.Time `json:"checked_at"`
	Score     int       `json:"score"`
	Grade     string    `json:"grade"`
	Summary   string    `json:"summary"`
	TLS       TLSResult `json:"tls"`
	SSH       SSHResult `json:"ssh"`
	Findings  []Finding `json:"findings"`
}

const dialTimeout = 6 * time.Second

// handshake connects to ip:port with SNI host and the given config tweaks.
func handshake(ctx context.Context, ip string, port int, host string, cfg *tls.Config) (*tls.ConnectionState, error) {
	d := net.Dialer{Timeout: dialTimeout}
	raw, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, fmt.Sprint(port)))
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(dialTimeout))
	c := cfg.Clone()
	c.ServerName = host
	c.InsecureSkipVerify = true // we verify separately so we can still describe bad chains
	conn := tls.Client(raw, c)
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	st := conn.ConnectionState()
	return &st, nil
}

var versionNames = map[uint16]string{
	tls.VersionTLS10: "TLS 1.0",
	tls.VersionTLS11: "TLS 1.1",
	tls.VersionTLS12: "TLS 1.2",
	tls.VersionTLS13: "TLS 1.3",
}

// Groups probed one at a time in TLS 1.3. Offering a single group means a
// successful handshake proves the server accepts that group.
var probeGroups = []struct {
	id   tls.CurveID
	name string
}{
	{tls.X25519MLKEM768, "X25519MLKEM768 (hybrid PQC)"},
	{tls.X25519, "X25519"},
	{tls.CurveP256, "P-256"},
	{tls.CurveP384, "P-384"},
	{tls.CurveP521, "P-521"},
}

func checkTLS(ctx context.Context, ip string, port int, host string) TLSResult {
	var r TLSResult
	var leafState *tls.ConnectionState
	var firstErr error

	for _, v := range []uint16{tls.VersionTLS13, tls.VersionTLS12, tls.VersionTLS11, tls.VersionTLS10} {
		st, err := handshake(ctx, ip, port, host, &tls.Config{MinVersion: v, MaxVersion: v})
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		r.Versions = append(r.Versions, versionNames[v])
		if leafState == nil {
			leafState = st
		}
	}
	if leafState == nil {
		r.Error = friendlyErr(firstErr)
		return r
	}
	r.Reachable = true

	if contains(r.Versions, "TLS 1.3") {
		for _, g := range probeGroups {
			cfg := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{g.id}}
			if _, err := handshake(ctx, ip, port, host, cfg); err == nil {
				r.Groups = append(r.Groups, g.name)
				if g.id == tls.X25519MLKEM768 {
					r.HybridPQC = true
				}
			}
		}
	}

	if contains(r.Versions, "TLS 1.2") {
		for _, cs := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
			cfg := &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, CipherSuites: []uint16{cs.ID}}
			if _, err := handshake(ctx, ip, port, host, cfg); err == nil {
				r.TLS12Suites = append(r.TLS12Suites, cs.Name)
				if cs.Insecure || !strings.Contains(cs.Name, "ECDHE") {
					r.weakTLS12Suites = append(r.weakTLS12Suites, cs.Name)
				}
			}
		}
	}

	certs := leafState.PeerCertificates
	for i, c := range certs {
		r.Certificates = append(r.Certificates, CertInfo{
			Subject:      c.Subject.CommonName,
			Issuer:       c.Issuer.CommonName,
			KeyAlgorithm: keyDesc(c),
			SigAlgorithm: c.SignatureAlgorithm.String(),
			NotAfter:     c.NotAfter,
			IsLeaf:       i == 0,
		})
	}
	if len(certs) > 0 {
		inter := x509.NewCertPool()
		for _, c := range certs[1:] {
			inter.AddCert(c)
		}
		_, err := certs[0].Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter})
		r.ChainValid = err == nil
		if err != nil {
			r.ChainError = err.Error()
		}
	}
	return r
}

func keyDesc(c *x509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA-%d", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	default:
		return c.PublicKeyAlgorithm.String()
	}
}

// checkSSH reads the server's unencrypted KEXINIT to list its algorithms.
func checkSSH(ctx context.Context, ip string, port int) SSHResult {
	r := SSHResult{Checked: true}
	d := net.Dialer{Timeout: dialTimeout}
	conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, fmt.Sprint(port)))
	if err != nil {
		r.Error = friendlyErr(err)
		return r
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(dialTimeout))
	br := bufio.NewReader(conn)

	// Banner (servers may send other lines first).
	for i := 0; i < 20; i++ {
		line, err := br.ReadString('\n')
		if err != nil {
			r.Error = "no SSH banner received"
			return r
		}
		if strings.HasPrefix(line, "SSH-") {
			r.Banner = strings.TrimSpace(line)
			break
		}
	}
	if r.Banner == "" {
		r.Error = "no SSH banner received"
		return r
	}
	r.Reachable = true
	if _, err := conn.Write([]byte("SSH-2.0-PQCReadinessCheck_1.0\r\n")); err != nil {
		r.Error = friendlyErr(err)
		return r
	}

	var hdr [5]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		r.Error = "could not read key exchange offer"
		return r
	}
	plen := binary.BigEndian.Uint32(hdr[:4])
	padLen := int(hdr[4])
	if plen < 1 || plen > 64*1024 || int(plen)-1 < padLen {
		r.Error = "malformed key exchange packet"
		return r
	}
	payload := make([]byte, int(plen)-1-padLen)
	if _, err := io.ReadFull(br, payload); err != nil {
		r.Error = "could not read key exchange offer"
		return r
	}
	if len(payload) < 17 || payload[0] != 20 { // SSH_MSG_KEXINIT
		r.Error = "unexpected first packet from server"
		return r
	}
	p := payload[17:] // msg byte + 16-byte cookie
	lists := make([][]string, 0, 3)
	for i := 0; i < 3 && len(p) >= 4; i++ {
		n := binary.BigEndian.Uint32(p[:4])
		if int(n) > len(p)-4 {
			break
		}
		lists = append(lists, strings.Split(string(p[4:4+n]), ","))
		p = p[4+n:]
	}
	if len(lists) < 2 {
		r.Error = "malformed key exchange packet"
		return r
	}
	r.KexAlgs, r.HostKeyAlgs = lists[0], lists[1]
	for _, k := range r.KexAlgs {
		if strings.Contains(k, "mlkem") || strings.Contains(k, "sntrup") {
			r.PQKex = append(r.PQKex, k)
		}
	}
	return r
}

func friendlyErr(err error) string {
	if err == nil {
		return "unknown error"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "connection timed out"
	}
	msg := err.Error()
	if strings.Contains(msg, "connection refused") {
		return "connection refused"
	}
	return msg
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
