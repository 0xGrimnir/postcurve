# PostCurve

[![PostCurve](https://api.postcurve.dev/api/badge?host=postcurve.dev)](https://postcurve.dev/?host=postcurve.dev)

PostCurve finds ECDSA P-256 and missing post-quantum protection across a domain's public cryptography, and tells you how to fix it.

- **The 2027 P-256 cutoffs.**
  - **23 February 2027:** Windows removes trust in ECDSA P-256 root certificates ([Microsoft Trusted Root Program](https://github.com/TrustedRootProgram/Program-Requirements/blob/main/Announcements.md)).
  - **15 March 2027:** Chrome ([announcement](https://blog.google/security/keeping-https-connections-safe-in-chrome/)) and Microsoft Edge, including WebView2 apps ([announcement](https://blogs.windows.com/msedgedev/2026/12/04/post-quantum-certificate-changes-coming-to-microsoft-edge/)), show a full-page warning for certificates that chain to a certificate authority with a P-256 key.

  PostCurve checks every CA between a site and the root, including roots the server never sends, and shows the status for each platform.
- **Post-quantum key exchange.** Whether servers accept hybrid X25519MLKEM768, and whether they actually choose it when a browser offers it. It also covers HelloRetryRequests, every group and TLS version accepted, and HTTP/3 over QUIC.
- **Everywhere else P-256 hides:**
  - DNSSEC zones signed with algorithm 13, and short RSA zone keys
  - mail server chains and STARTTLS, DKIM key strength, and CAA records
  - OpenID Connect signing keys published as ES256
  - SSH key exchange, host keys, deprecated algorithms and OpenSSH version
  - TLS on ports 465, 587, 636, 993, 995 and 8443
  - IKEv2 VPN gateways, including ML-KEM as an additional key exchange (RFC 9370)
  - SSH and PGP keys on GitHub and GitLab accounts, and PGP keys for email addresses
  - with the command-line tool, your own source code, configs, dependency manifests, keys, certificates and binaries

Every finding comes with fix steps. There are step-by-step snippets for nginx, Apache, Caddy, HAProxy, IIS, Go, Node.js, Cloudflare, CloudFront and certbot/acme.sh, filled in with your domain.

The hosted version is free at **https://postcurve.dev**. It offers single checks, bulk checks of up to 25 domains, subdomain and issuing-CA discovery from Certificate Transparency logs, pasted chains, and key checks. Results can be exported as client reports, a CycloneDX 1.6 CBOM, or an Ed25519-signed result anyone can verify.

## Command-line tool

Download a binary from [Releases](https://github.com/0xGrimnir/postcurve/releases), or build it with Go 1.24 or later:

```
go build -o postcurve ./cmd/postcurve
```

```
postcurve check example.com                       # chain, Windows/Edge/Chrome dates, key exchange, HTTP/3
postcurve check -f domains.txt --csv > out.csv    # bulk, no limit
postcurve check --all example.com                 # plus DNSSEC, CAA, mail, DKIM, signing keys, SSH, ports, VPN
postcurve check --html -f domains.txt > r.html    # client report with an executive summary (or --md)
postcurve check --all --pdf report.pdf example.com # the same report as a PDF (uses Edge or Chrome)
postcurve check --cbom example.com > cbom.json    # CycloneDX 1.6 cryptographic bill of materials
postcurve check --fail-on p256ca -f domains.txt   # exit status 1 if any domain chains to a P-256 CA
postcurve discover --issuers example.com | postcurve check -f -
postcurve fix example.com                         # fix steps for the detected server (or --server go)
postcurve chain fullchain.pem                     # a saved chain, no network needed
postcurve keys github:octocat                     # or gitlab:USER, or an email address
postcurve scan . --fail-on warn                   # P-256 and missing PQ in code, configs, keys, binaries
postcurve verify result.jws                       # check a signed result from the API
postcurve mcp                                     # MCP server for AI assistants (stdio)
```

## For AI assistants

`postcurve mcp` is a [Model Context Protocol](https://modelcontextprotocol.io) server. Its tools are `check_site`, `check_domain`, `discover_hostnames`, `check_chain`, `check_keys`, `fix_steps`, `scan_path` and `cbom`.

```json
{ "mcpServers": { "postcurve": { "command": "postcurve", "args": ["mcp"] } } }
```

The repository is also a Claude Code plugin with an agent skill ([skills/postcurve/SKILL.md](skills/postcurve/SKILL.md)):

```
/plugin marketplace add 0xGrimnir/postcurve
```

## GitHub Action

```yaml
- uses: 0xGrimnir/postcurve@v1.0.0
  with:
    domains: |
      example.com
      www.example.com
    fail-on: p256ca          # p256ca | fail | warn | none
    domain-checks: "false"   # "true" adds DNSSEC, CAA, mail, DKIM and signing keys
```

A complete scheduled workflow is in [examples/postcurve-workflow.yml](examples/postcurve-workflow.yml).

## How the checks work

| Check | What PostCurve does |
|---|---|
| HTTPS chain | One TLS handshake reads the served chain. Trust paths are built against the system root store (Mozilla's on Linux), and every CA certificate is inspected for a P-256 key. Roots at the top of each path are checked against Windows' 23 February rule. |
| Post-quantum key exchange | The first handshake offers the same key shares Chrome does (X25519MLKEM768 and X25519). PostCurve reads the server's choice and any HelloRetryRequest straight from the plaintext ServerHello. A second handshake offers only X25519MLKEM768: completing it means support. |
| Versions and groups | One handshake per TLS version (1.0 to 1.3) and per TLS 1.3 group (X25519MLKEM768, X25519, P-256, P-384, P-521). |
| HTTP/3 | A minimal QUIC v1 client (RFC 9000/9001, standard library only) sends an Initial packet to UDP 443 and decrypts the server's Initial to read the chosen group. It never completes a handshake. |
| DNSSEC | DNSKEY and DS records at the zone apex, with key roles and RSA sizes. A built-in DNS client means no third-party dependencies. |
| CAA | CAA records at the host and each parent, the way a CA looks them up. |
| Mail | MX lookup, then SMTP STARTTLS on the two most-preferred servers: chain inspection plus the post-quantum handshake. Needs outbound port 25. |
| DKIM | TXT records at about forty common selectors; RSA sizes and Ed25519 keys. |
| Signing keys | `/.well-known/openid-configuration`, then the published JWKS. ES256 and P-256 keys are flagged. |
| SSH | Reads the server's KEXINIT offer without authenticating: key exchange, host keys, ciphers, MACs and the OpenSSH version. |
| Other TLS ports | Implicit TLS on 465, 636, 993, 995 and 8443, and STARTTLS on 587. |
| VPN | IKEv2 IKE_SA_INIT to UDP 500 at common VPN hostnames, offering classical groups plus ML-KEM-768/1024/512 as an additional key exchange. It handles cookies and INVALID_KE_PAYLOAD, then stops after the first reply. |
| Discovery | Certificate Transparency search through crt.sh. Each issuing CA's key type comes from its certificate, fetched from the address in an issued certificate. |
| Keys | `github.com/USER.keys` and `.gpg`, the GitLab equivalents, Web Key Directory and keys.openpgp.org. OpenPGP v4 and v6 packets are parsed, including the post-quantum algorithms. |
| Local scan | Source and config patterns, `go.mod`, `package.json`, Dockerfiles, PEM/DER/SSH/PGP keys and certificates, and Go build info and OpenSSL versions inside binaries. `.env` files, `.git` and `node_modules` are skipped. |

Safety limits:
- Every outbound connection, including redirects, discovery documents and CA certificate downloads, goes through a guard that refuses private, loopback, link-local, CGNAT and reserved addresses.
- Each check uses only the ports listed above, and sends only the first messages any client would.
- The hosted API rate-limits per client network and caches results.

Browsers can build trust paths differently from a public root store, and results come from one network at one point in time. Treat them as strong guidance, not a compliance certification.

## API

| Endpoint | Returns |
|---|---|
| `GET /api/check?host=` | HTTPS result: `verdict`, `platforms`, `p256CA`, `hybridPQ`, `defaultGroup`, `groups`, `tlsVersions`, `http3`, chains, findings. Add `stream=1` for live progress (NDJSON). |
| `GET /api/domain?host=` | DNSSEC, CAA, mail, DKIM, signing keys, SSH, other TLS ports and VPN sections |
| `POST /api/bulk` with `{"hosts": [...]}` | Up to 25 summaries |
| `POST /api/chain` with `{"pem": "..."}` | Result for a pasted chain |
| `GET /api/discover?domain=` | Hostnames and issuing CAs from Certificate Transparency |
| `GET /api/keys?github=` / `gitlab=` / `email=` | Published SSH and PGP keys |
| `GET /api/fix?server=&host=` | Fix steps (`ca=1`, `key=1`, `pq=1` to choose which) |
| `GET /api/cbom?host=` | CycloneDX 1.6 CBOM |
| `GET /api/report?host=` | Printable report (repeat `host` for up to 25 recent results; `print=1` opens the print dialog) |
| `GET /api/attest?host=` | Ed25519-signed result (compact JWS) |
| `GET /.well-known/jwks.json` | Public key for verifying signed results |
| `GET /api/badge?host=` | SVG status badge |

## Repository layout

```
check/                 the checks (Go standard library only)
cmd/postcurve/         command-line tool and MCP server
cmd/postcurve-api/     HTTP API behind postcurve.dev
site/                  static website (no build step)
skills/, .claude-plugin/  agent skill and Claude Code plugin
action.yml             GitHub Action
```

## Running your own

See [DEPLOY.md](DEPLOY.md). `GITHUB_URL` and `GITLAB_URL` point key checks at GitHub Enterprise or self-managed GitLab.

## License

Copyright 2026 [Tyler L. Jones](https://orcid.org/0009-0007-5393-7584). Licensed under the [Apache License, Version 2.0](LICENSE).

You're welcome to use, modify and redistribute PostCurve. Redistributions and derivative works must keep the copyright notice and the [NOTICE](NOTICE) file crediting the original author.
