package check

import "strings"

// Step-by-step fixes per server or platform, with the host filled in.

// FixStep is one titled step with an optional snippet to copy.
type FixStep struct {
	Title string `json:"title"`
	Text  string `json:"text"`
	Code  string `json:"code,omitempty"`
}

// FixNeeds says which problems the steps should cover.
type FixNeeds struct {
	CA  bool `json:"ca"`  // replace a certificate that chains to a P-256 CA or root
	Key bool `json:"key"` // move the site's own key off P-256
	PQ  bool `json:"pq"`  // turn on hybrid post-quantum key exchange
}

// FixServers lists the servers and platforms with steps, in display order.
var FixServers = []struct{ ID, Name string }{
	{"nginx", "nginx"}, {"apache", "Apache"}, {"caddy", "Caddy"}, {"haproxy", "HAProxy"},
	{"iis", "IIS / Windows"}, {"go", "Go"}, {"node", "Node.js"},
	{"cloudflare", "Cloudflare"}, {"cloudfront", "CloudFront"}, {"acme", "certbot / acme.sh"},
}

// NeedsFor reads which fixes a result calls for.
func NeedsFor(r *Result) FixNeeds {
	n := FixNeeds{}
	for _, f := range r.Findings {
		bad := f.Severity == "fail" || f.Severity == "warn"
		switch f.ID {
		case "p256ca", "winroot":
			n.CA = n.CA || bad
		case "leafkey":
			n.Key = n.Key || bad
		case "pqkex", "h3":
			n.PQ = n.PQ || bad
		}
	}
	return n
}

// DefaultFixServer picks the tab to open first from what the check saw.
func DefaultFixServer(r *Result, need FixNeeds) string {
	sv := strings.ToLower(r.Server)
	switch {
	case r.CDN == "Cloudflare":
		return "cloudflare"
	case r.CDN == "Amazon CloudFront":
		return "cloudfront"
	case strings.Contains(sv, "nginx"):
		return "nginx"
	case strings.Contains(sv, "apache"):
		return "apache"
	case strings.Contains(sv, "caddy"):
		return "caddy"
	case strings.Contains(sv, "microsoft-iis"):
		return "iis"
	case need.PQ:
		return "nginx"
	}
	return "acme"
}

// FixSteps returns the steps for one server.
func FixSteps(server, host string, need FixNeeds) []FixStep {
	H := host
	if H == "" {
		H = "example.com"
	}
	var s []FixStep
	newCert := "Get the replacement certificate first (the certbot / acme.sh tab shows how), or ask your CA for one issued from a P-384 or RSA-3072+ CA key and root."
	certOrKey := need.CA || need.Key
	switch server {
	case "nginx":
		if certOrKey {
			s = append(s, FixStep{"Install the new certificate with its full chain", newCert,
				"ssl_certificate     /etc/letsencrypt/live/" + H + "/fullchain.pem;\nssl_certificate_key /etc/letsencrypt/live/" + H + "/privkey.pem;"})
		}
		if need.PQ {
			s = append(s, FixStep{"Accept post-quantum key exchange", "Needs nginx built against OpenSSL 3.5 or later. Run nginx -V to check. List X25519MLKEM768 first so it's preferred.",
				"# in the http or server block\nssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;"})
		}
		s = append(s, FixStep{"Apply", "Test the configuration, then reload without dropping connections.", "sudo nginx -t && sudo systemctl reload nginx"})
	case "apache":
		if certOrKey {
			s = append(s, FixStep{"Install the new certificate with its full chain", newCert,
				"SSLCertificateFile    /etc/letsencrypt/live/" + H + "/fullchain.pem\nSSLCertificateKeyFile /etc/letsencrypt/live/" + H + "/privkey.pem"})
		}
		if need.PQ {
			s = append(s, FixStep{"Accept post-quantum key exchange", "Needs Apache httpd linked against OpenSSL 3.5 or later.",
				"SSLProtocol -all +TLSv1.2 +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp384r1"})
		}
		s = append(s, FixStep{"Apply", "On Red Hat-style systems the service is httpd rather than apache2.", "sudo apachectl configtest && sudo systemctl reload apache2"})
	case "caddy":
		if certOrKey {
			s = append(s, FixStep{"Ask for a P-384 key", "Add this to the global options block at the top of your Caddyfile. Caddy uses it the next time it issues the certificate.",
				"{\n\tkey_type p384\n}"})
		}
		if need.PQ {
			s = append(s, FixStep{"Accept post-quantum key exchange", "Recent Caddy releases offer X25519MLKEM768 by default. Upgrade Caddy and remove any custom curves list from your tls directive.", "caddy upgrade"})
		}
		s = append(s, FixStep{"Apply", "Reload Caddy to pick up the change.", "caddy reload --config /etc/caddy/Caddyfile"})
	case "haproxy":
		if certOrKey {
			s = append(s, FixStep{"Install the new certificate with its full chain", "HAProxy reads one PEM file holding the full chain and the private key. " + newCert,
				"frontend https\n    bind :443 ssl crt /etc/haproxy/certs/" + H + ".pem"})
		}
		if need.PQ {
			s = append(s, FixStep{"Accept post-quantum key exchange", "Needs HAProxy built against OpenSSL 3.5 or later.",
				"global\n    ssl-default-bind-curves X25519MLKEM768:X25519:P-384"})
		}
		s = append(s, FixStep{"Apply", "Check the configuration, then reload.", "sudo haproxy -c -f /etc/haproxy/haproxy.cfg && sudo systemctl reload haproxy"})
	case "iis":
		if certOrKey {
			s = append(s, FixStep{"Request a P-384 certificate", "Save this as request.inf, create the request with certreq, send request.csr to your CA, then import the issued certificate under Server Certificates in IIS Manager and select it in the site's https binding. Check that the CA's root isn't a P-256 root: Windows stops trusting those on 23 February 2027.",
				"[NewRequest]\nSubject = \"CN=" + H + "\"\nKeyAlgorithm = ECDSA_P384\nKeyLength = 384\nHashAlgorithm = SHA384\nProviderName = \"Microsoft Software Key Storage Provider\"\nMachineKeySet = TRUE\nRequestType = PKCS10\n[Extensions]\n2.5.29.17 = \"{text}\"\n_continue_ = \"dns=" + H + "\"\n\n# then, in PowerShell:\ncertreq -new request.inf request.csr"})
		}
		if need.PQ {
			s = append(s, FixStep{"Post-quantum key exchange", "Support depends on your Windows Server version. Check Microsoft's current documentation, or put a proxy or CDN that supports X25519MLKEM768 in front of IIS.", ""})
		}
	case "go":
		if certOrKey {
			s = append(s, FixStep{"Generate a P-384 key and request", "Send the request to your CA, or use an ACME client with a P-384 key (see the certbot / acme.sh tab).",
				"openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes \\\n  -keyout " + H + ".key -out " + H + ".csr -subj \"/CN=" + H + "\" -addext \"subjectAltName=DNS:" + H + "\""})
		}
		if need.PQ {
			s = append(s, FixStep{"Accept post-quantum key exchange", "Go 1.24 and later offer X25519MLKEM768 by default. Upgrade Go and leave CurvePreferences unset, or list X25519MLKEM768 first if you set it.",
				"srv := &http.Server{\n\tAddr: \":443\",\n\tTLSConfig: &tls.Config{\n\t\tMinVersion:       tls.VersionTLS12,\n\t\tCurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP384},\n\t},\n}\nlog.Fatal(srv.ListenAndServeTLS(\"fullchain.pem\", \"" + H + ".key\"))"})
		}
	case "node":
		if certOrKey {
			s = append(s, FixStep{"Load the new certificate with its full chain", newCert,
				"const server = https.createServer({\n  key: fs.readFileSync('/etc/letsencrypt/live/" + H + "/privkey.pem'),\n  cert: fs.readFileSync('/etc/letsencrypt/live/" + H + "/fullchain.pem'),\n}, app);"})
		}
		if need.PQ {
			s = append(s, FixStep{"Accept post-quantum key exchange", "Needs Node.js built with OpenSSL 3.5 or later. Check with the first command; current Node 22 and 24 releases bundle it.",
				"node -p process.versions.openssl\n\n// then, in your server options:\nconst server = https.createServer({\n  key, cert,\n  ecdhCurve: 'X25519MLKEM768:X25519:secp384r1',\n  minVersion: 'TLSv1.2',\n}, app);"})
		}
	case "cloudflare":
		if certOrKey {
			s = append(s, FixStep{"Change the edge certificate", "In the Cloudflare dashboard open SSL/TLS, then Edge Certificates. Check which certificate authority issues your edge certificate and choose one without a P-256 CA key, or follow Cloudflare's guidance for the 2027 changes. Cloudflare manages the edge key itself.", ""})
		}
		if need.PQ {
			s = append(s, FixStep{"Post-quantum key exchange", "Cloudflare offers X25519MLKEM768 to browsers at its edge. If this check says it's off, make sure the hostname is proxied (orange cloud) and no custom TLS settings restrict it.", ""})
		}
	case "cloudfront":
		if certOrKey {
			s = append(s, FixStep{"Request a P-384 certificate from AWS Certificate Manager", "CloudFront certificates must be in us-east-1. Amazon's P-384 certificates chain to a P-384 root. Validate it, then select it in the distribution's settings.",
				"aws acm request-certificate --region us-east-1 \\\n  --domain-name " + H + " --validation-method DNS \\\n  --key-algorithm EC_secp384r1"})
		}
		if need.PQ {
			s = append(s, FixStep{"Post-quantum key exchange", "CloudFront offers hybrid post-quantum key exchange on its security policies. If this check says it's off, check that requests reach CloudFront directly and look at the distribution's security policy (TLS1.3_2025 is TLS 1.3 only).", ""})
		}
	case "acme":
		s = append(s, FixStep{"Reissue with a P-384 key (certbot)", "Let's Encrypt's current ECDSA chain uses P-384 keys, so this fixes both your key and the chain. Reload your web server afterwards.",
			"sudo certbot renew --cert-name " + H + " --key-type ecdsa --elliptic-curve secp384r1 --force-renewal"})
		s = append(s, FixStep{"Or RSA-3072 (certbot)", "If some of your clients can't use ECDSA.", "sudo certbot renew --cert-name " + H + " --key-type rsa --rsa-key-size 3072 --force-renewal"})
		s = append(s, FixStep{"acme.sh", "Then reinstall the certificate with your usual --install-cert command.", "acme.sh --issue -d " + H + " --keylength ec-384 --force"})
	}
	return s
}
