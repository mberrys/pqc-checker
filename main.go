// pqc-checker: a free web tool that grades a public host's TLS, certificates
// and SSH for post-quantum readiness, mapped to the NSA advisory
// "Immediate Actions to Push Toward Post-Quantum" (Dec 2026) and CNSA 2.0.
package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/mail"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed web
var webFS embed.FS

var allowedTLSPorts = map[int]bool{443: true, 8443: true, 993: true, 995: true, 465: true, 636: true}
var allowedSSHPorts = map[int]bool{22: true, 2222: true}

func main() {
	addr := envOr("ADDR", ":8080")
	leads := envOr("LEADS_FILE", "leads.jsonl")
	lim := newLimiter(10, time.Minute) // 10 scans per IP per minute

	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServerFS(mustSub(webFS, "web")))
	mux.HandleFunc("GET /api/check", func(w http.ResponseWriter, r *http.Request) {
		if !lim.allow(clientIP(r)) {
			httpErr(w, http.StatusTooManyRequests, "Too many checks. Please wait a minute.")
			return
		}
		handleCheck(w, r)
	})
	mux.HandleFunc("POST /api/waitlist", func(w http.ResponseWriter, r *http.Request) {
		if !lim.allow(clientIP(r)) {
			httpErr(w, http.StatusTooManyRequests, "Too many requests.")
			return
		}
		handleWaitlist(w, r, leads)
	})
	log.Printf("listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, securityHeaders(mux)))
}

func handleCheck(w http.ResponseWriter, r *http.Request) {
	host, port, err := parseTarget(r.URL.Query().Get("host"))
	if err != nil {
		httpErr(w, http.StatusBadRequest, err.Error())
		return
	}
	sshPort := 0
	if s := r.URL.Query().Get("ssh"); s != "" && s != "0" {
		sshPort, _ = strconv.Atoi(s)
		if !allowedSSHPorts[sshPort] {
			httpErr(w, http.StatusBadRequest, "SSH port must be 22 or 2222.")
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()

	ip, err := resolvePublic(ctx, host)
	if err != nil {
		httpErr(w, http.StatusBadRequest, err.Error())
		return
	}
	rep := Report{Host: host, Port: port, IP: ip, CheckedAt: time.Now().UTC()}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); rep.TLS = checkTLS(ctx, ip, port, host) }()
	if sshPort != 0 {
		wg.Add(1)
		go func() { defer wg.Done(); rep.SSH = checkSSH(ctx, ip, sshPort) }()
	}
	wg.Wait()
	grade(&rep)

	if r.URL.Query().Get("format") == "cbom" {
		w.Header().Set("Content-Type", "application/vnd.cyclonedx+json")
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", host+"-cbom.json"))
		_ = json.NewEncoder(w).Encode(toCBOM(&rep))
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

func handleWaitlist(w http.ResponseWriter, r *http.Request, path string) {
	var in struct {
		Email   string `json:"email"`
		Host    string `json:"host"`
		Company string `json:"company"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil {
		httpErr(w, http.StatusBadRequest, "Invalid request.")
		return
	}
	addr, err := mail.ParseAddress(strings.TrimSpace(in.Email))
	if err != nil || !strings.Contains(addr.Address, ".") {
		httpErr(w, http.StatusBadRequest, "Please enter a valid email address.")
		return
	}
	rec, _ := json.Marshal(map[string]string{
		"email": addr.Address, "host": trim(in.Host, 255), "company": trim(in.Company, 255),
		"at": time.Now().UTC().Format(time.RFC3339),
	})
	leadMu.Lock()
	defer leadMu.Unlock()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		log.Printf("waitlist write: %v", err)
		httpErr(w, http.StatusInternalServerError, "Could not save. Please try again.")
		return
	}
	defer f.Close()
	_, _ = f.Write(append(rec, '\n'))
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

var leadMu sync.Mutex

// parseTarget accepts "example.com", "example.com:8443" or a pasted URL.
func parseTarget(s string) (string, int, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimPrefix(strings.TrimPrefix(s, "https://"), "http://")
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if s == "" {
		return "", 0, errors.New("Enter a domain name, such as example.com.")
	}
	host, port := s, 443
	if h, p, err := net.SplitHostPort(s); err == nil {
		host = h
		port, _ = strconv.Atoi(p)
	}
	if !allowedTLSPorts[port] {
		return "", 0, errors.New("Port must be one of 443, 8443, 465, 636, 993 or 995.")
	}
	if len(host) > 253 || (!strings.Contains(host, ".") && os.Getenv("DEV_ALLOW_PRIVATE") != "1") || strings.ContainsAny(host, " _@") {
		return "", 0, errors.New("Enter a public domain name, such as example.com.")
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return "", 0, errors.New("Enter a domain name rather than an IP address.")
	}
	return host, port, nil
}

// resolvePublic resolves host and refuses private, loopback and other
// non-public addresses so the checker cannot be used to probe internal networks.
func resolvePublic(ctx context.Context, host string) (string, error) {
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addrs) == 0 {
		return "", errors.New("That domain did not resolve.")
	}
	for _, a := range addrs {
		a = a.Unmap()
		if !isPublic(a) {
			return "", errors.New("That domain points to a private or reserved address.")
		}
	}
	for _, a := range addrs { // prefer IPv4 for reachability
		if a.Unmap().Is4() {
			return a.Unmap().String(), nil
		}
	}
	return addrs[0].String(), nil
}

var reserved = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"), // CGNAT
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
}

func isPublic(a netip.Addr) bool {
	if os.Getenv("DEV_ALLOW_PRIVATE") == "1" { // local testing only
		return true
	}
	if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() ||
		a.IsMulticast() || a.IsUnspecified() || a.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range reserved {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// limiter is a small fixed-window per-IP rate limiter.
type limiter struct {
	mu     sync.Mutex
	n      int
	window time.Duration
	hits   map[string][]time.Time
}

func newLimiter(n int, window time.Duration) *limiter {
	return &limiter{n: n, window: window, hits: map[string][]time.Time{}}
}

func (l *limiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	h := l.hits[ip][:0]
	for _, t := range l.hits[ip] {
		if now.Sub(t) < l.window {
			h = append(h, t)
		}
	}
	if len(h) >= l.n {
		l.hits[ip] = h
		return false
	}
	l.hits[ip] = append(h, now)
	if len(l.hits) > 10000 { // crude memory bound
		l.hits = map[string][]time.Time{ip: l.hits[ip]}
	}
	return true
}

// clientIP is the address the rate limits count. With TRUST_PROXY=N (N proxies in front of
// this server, such as Render's load balancer), it is the Nth X-Forwarded-For entry from the
// right: the address the outermost trusted proxy saw. Entries further left are whatever the
// client sent, so counting the leftmost one let anyone skip the limit with a made-up header.
func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		h = r.RemoteAddr
	}
	n, err := strconv.Atoi(os.Getenv("TRUST_PROXY"))
	if err != nil && strings.EqualFold(os.Getenv("TRUST_PROXY"), "true") {
		n = 1 // "true" reads as one proxy rather than silently none
	}
	if n <= 0 {
		return h
	}
	var hops []string
	for _, line := range r.Header.Values("X-Forwarded-For") {
		for _, p := range strings.Split(line, ",") {
			if p = strings.TrimSpace(p); p != "" {
				hops = append(hops, p)
			}
		}
	}
	if len(hops) < n { // did not come through every proxy
		return h
	}
	return hops[len(hops)-n]
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self'; script-src 'self'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		h.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

func httpErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func trim(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n]
	}
	return s
}

func mustSub(f embed.FS, dir string) fs.FS {
	s, err := fs.Sub(f, dir)
	if err != nil {
		panic(err)
	}
	return s
}
