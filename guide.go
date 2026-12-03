package main

// guide holds the long-form explanation shown when a finding is opened in the
// report: why it matters in plain language, concrete steps, and which step of
// the NSA advisory (PP-26-4956) it maps to.
type guideEntry struct {
	Why      string
	Steps    []string
	Advisory string
	// ProseDetail means the finding's Detail only restates Why, so the
	// report drops it rather than showing the same point twice.
	ProseDetail bool
}

var guide = map[string]guideEntry{
	"tls13": {
		ProseDetail: true,
		Why:         "Post-quantum key exchange only exists in TLS 1.3. Until the server speaks TLS 1.3, nothing else on this list can be turned on.",
		Steps: []string{
			"Find what terminates TLS for this host: the web server, a load balancer, or a CDN.",
			"Upgrade it to a release built on OpenSSL 3.5+, BoringSSL, or Go 1.24+.",
			"Enable TLS 1.3 in its config (for nginx: ssl_protocols TLSv1.2 TLSv1.3;).",
			"Run this check again to confirm.",
		},
		Advisory: "Step 2: Move TLS services to TLS 1.3 with approved crypto profiles.",
	},
	"legacy-tls": {
		ProseDetail: true,
		Why:         "TLS 1.0 and 1.1 are deprecated, have known weaknesses, and have no path to post-quantum security. Leaving them on lets old or malicious clients downgrade.",
		Steps: []string{
			"Remove TLSv1 and TLSv1.1 from the server's protocol list.",
			"Check your logs first for any client that still needs them, and plan its upgrade.",
			"Run this check again to confirm only TLS 1.2 and 1.3 remain.",
		},
		Advisory: "Step 2: Where TLS 1.3 is not possible, use TLS 1.2 and record the exception.",
	},
	"no-pqc-kex": {
		ProseDetail: true,
		Why:         "Without a post-quantum key exchange, anyone who records this traffic today can decrypt it once a large quantum computer exists. That is the \"harvest now, decrypt later\" risk the advisory is most worried about.",
		Steps: []string{
			"Upgrade the TLS library to one that supports X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, Go 1.24+, rustls 0.23+).",
			"Add X25519MLKEM768 to the key exchange groups, ahead of X25519 (for OpenSSL: Groups = X25519MLKEM768:X25519:P-384).",
			"If a CDN or load balancer sits in front, turn on its post-quantum option instead.",
			"Run this check again; the Hybrid PQC answer should turn green.",
		},
		Advisory: "Step 2: Enable PQC settings where available, using RFC 10024 for hybrid key exchange.",
	},
	"non-cnsa-groups": {
		ProseDetail: true,
		Why:         "CNSA, the NSA's algorithm list for national security systems, allows only P-384 or P-521 curves. X25519 and P-256 are fine for most commercial use but count as findings in a national security inventory.",
		Steps: []string{
			"Decide whether this host serves national security systems or a contract that requires CNSA.",
			"If it does, restrict groups to PQC hybrids and P-384 (and P-521 if needed).",
			"If it doesn't, record the decision in your inventory and move on.",
		},
		Advisory: "Step 1: Record algorithms not approved in CNSA 2.0 or CNSA 1.0.",
	},
	"weak-suites": {
		Why: "These TLS 1.2 cipher suites lack forward secrecy or use legacy ciphers. A stolen server key could decrypt recorded sessions, and some are open to known attacks.",
		Steps: []string{
			"Limit TLS 1.2 to ECDHE suites with AES-GCM or ChaCha20-Poly1305.",
			"Remove suites starting with TLS_RSA_ and any using CBC, 3DES or RC4.",
			"Run this check again to confirm the list is empty.",
		},
		Advisory: "Step 2: Remove weaker options from cipher suite preferences.",
	},
	"bad-chain": {
		Why: "Browsers and clients will reject or warn on this certificate. It also means the chain of trust you'd need to swap for post-quantum certificates later isn't in order today.",
		Steps: []string{
			"Install the full chain (server certificate plus intermediates) that your CA provides.",
			"Make sure the certificate covers this exact hostname.",
			"Run this check again to confirm the chain validates.",
		},
		Advisory: "Step 4: Review X.509 certificates, CAs and trust chains in use.",
	},
	"cert-key": {
		Why: "Every RSA and elliptic-curve key can be broken by a large quantum computer. For now the practical step is to know where each key lives and who owns it, so it can be reissued quickly when post-quantum certificates are available.",
		Steps: []string{
			"Add this certificate to your inventory with its owner and renewal date.",
			"For national security systems, reissue now with ECDSA P-384 or RSA-3072+.",
			"Ask your CA when it will issue ML-DSA (post-quantum) certificates, and plan the switch.",
		},
		Advisory: "Step 4: Replace or reissue certificates that rely on deprecated algorithms, and track owners.",
	},
	"broken-hash": {
		Why: "SHA-1 and MD5 signatures can be forged today, without a quantum computer.",
		Steps: []string{
			"Reissue the certificate with SHA-256 or stronger (SHA-384 for CNSA).",
			"Replace any intermediate signed with SHA-1.",
		},
		Advisory: "Step 4: Replace or reissue certificates that rely on deprecated algorithms.",
	},
	"expired": {
		Why: "An expired certificate breaks connections and suggests renewals aren't tracked, which the advisory asks you to fix before the post-quantum reissue wave.",
		Steps: []string{
			"Renew the certificate now.",
			"Set up automatic renewal (ACME) or a calendar owner for it.",
		},
		Advisory: "Step 4: Track which teams own each certificate so renewals stay aligned.",
	},
	"ssh-no-pqc": {
		Why: "SSH sessions to this host can be recorded now and decrypted later. Admin sessions often carry passwords and secrets.",
		Steps: []string{
			"Upgrade OpenSSH to 9.9 or later (10.0+ uses mlkem768x25519-sha256 by default).",
			"Or add KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com to the front of sshd_config.",
			"Restart sshd and run this check again with SSH ticked.",
		},
		Advisory: "Step 1 and Step 5: Inventory SSH and update software to enable PQC.",
	},
	"ssh-weak": {
		Why: "SHA-1 key exchange and DSA host keys are deprecated and weaken every SSH session to this host.",
		Steps: []string{
			"Remove diffie-hellman-*-sha1 from KexAlgorithms in sshd_config.",
			"Remove any ssh-dss host key and its HostKey line.",
			"Restart sshd and run this check again.",
		},
		Advisory: "Step 1: Flag deprecated Diffie-Hellman groups and DSA.",
	},
}

func enrich(fs []Finding) {
	for i := range fs {
		if g, ok := guide[fs[i].ID]; ok {
			fs[i].Why, fs[i].Steps, fs[i].Advisory = g.Why, g.Steps, g.Advisory
			if g.ProseDetail {
				fs[i].Detail = ""
			}
		}
	}
}
