# PostCurve

[![PostCurve](https://api.postcurve.dev/api/badge?host=postcurve.dev)](https://postcurve.dev/?host=postcurve.dev)

PostCurve finds ECDSA P-256 and missing post-quantum protection across a domain's public cryptography.

- **Chrome's P-256 CA cutoff.** From 15 March 2027, Chrome intends to show a full-page warning for certificates that chain to a certificate authority with an ECDSA P-256 key ([announcement](https://blog.google/security/keeping-https-connections-safe-in-chrome/)). PostCurve checks every CA between a site and the root, including roots the server never sends.
- **Post-quantum key exchange.** Whether HTTPS and mail servers accept hybrid X25519MLKEM768.
- **Everywhere else P-256 hides:**
  - DNSSEC zones signed with algorithm 13
  - OpenID Connect signing keys published as ES256
  - mail server certificate chains
  - SSH host keys and key exchange

Every finding comes with fix steps for the server, CDN or certificate tool it detects.

The hosted version is free at **https://postcurve.dev**. It offers single checks, bulk checks of up to 25 domains, and subdomain discovery from Certificate Transparency logs.

## Command-line tool

Download a binary from [Releases](https://github.com/0xGrimnir/postcurve/releases), or build it with Go 1.24 or later:

```
go build -o postcurve ./cmd/postcurve
```

```
postcurve check example.com                       # chain of trust, findings and fix steps
postcurve check -f domains.txt --csv > out.csv    # bulk, no limit
postcurve check --domain --ssh example.com        # plus DNSSEC, mail, signing keys, SSH
postcurve discover example.com | postcurve check -f -
postcurve check --fail-on p256ca -f domains.txt   # exit status 1 if any domain chains to a P-256 CA
```

## GitHub Action

```yaml
- uses: 0xGrimnir/postcurve@v1.0.0
  with:
    domains: |
      example.com
      www.example.com
    fail-on: p256ca          # p256ca | fail | warn | none
    domain-checks: "false"   # "true" adds DNSSEC, mail and signing keys
```

A complete scheduled workflow is in [examples/postcurve-workflow.yml](examples/postcurve-workflow.yml).

## How the checks work

| Check | What PostCurve does |
|---|---|
| HTTPS chain | One TLS handshake reads the served chain. Trust paths are then built against the system root store (Mozilla's on Linux), and every CA certificate is inspected for a P-256 key. |
| Post-quantum key exchange | A second handshake offers only X25519MLKEM768. Completing it means support. |
| DNSSEC | DNSKEY and DS records at the zone apex (found by walking up to the first name with NS records). A built-in DNS client means no third-party dependencies. |
| Mail | MX lookup, then SMTP STARTTLS on the two most-preferred servers: chain inspection plus the post-quantum handshake. Needs outbound port 25. |
| Signing keys | `/.well-known/openid-configuration`, then the published JWKS. ES256 and P-256 keys are flagged. |
| SSH | Reads the server's KEXINIT offer without authenticating. Command-line only. |
| Discovery | Certificate Transparency search through crt.sh. |

Safety limits:
- Every outbound connection, including redirects and discovery documents, goes through a guard that refuses private, loopback, link-local, CGNAT and reserved addresses.
- Each check uses only the ports listed above.
- The hosted API rate-limits per client network and caches results.

Browsers can build trust paths differently from a public root store, so treat results as strong guidance.

## API

| Endpoint | Returns |
|---|---|
| `GET /api/check?host=` | HTTPS result (`verdict`, `p256CA`, `hybridPQ`, chains, findings) |
| `GET /api/domain?host=` | DNSSEC, mail and signing-key sections |
| `POST /api/bulk` with `{"hosts": [...]}` | Up to 25 summaries |
| `GET /api/discover?domain=` | Hostnames from Certificate Transparency |
| `GET /api/badge?host=` | SVG status badge |

## Repository layout

```
check/                 the checks (Go standard library only)
cmd/postcurve/         command-line tool
cmd/postcurve-api/     HTTP API behind postcurve.dev
site/                  static website (no build step)
action.yml             GitHub Action
```

## Running your own

See [DEPLOY.md](DEPLOY.md).

## License

Copyright 2026 [Tyler L. Jones](https://orcid.org/0009-0007-5393-7584). Licensed under the [Apache License, Version 2.0](LICENSE).

You're welcome to use, modify and redistribute PostCurve. Redistributions and derivative works must keep the copyright notice and the [NOTICE](NOTICE) file crediting the original author.
