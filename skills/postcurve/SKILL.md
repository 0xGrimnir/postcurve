---
name: postcurve
description: Check websites, domains, certificate chains, published keys and local code for ECDSA P-256 (Windows distrusts P-256 roots from 23 February 2027; Chrome and Edge distrust P-256 CA keys from 15 March 2027) and for missing post-quantum key exchange, then give step-by-step fixes. Use when someone asks whether their site will break in 2027, about P-256, post-quantum readiness, X25519MLKEM768, a CBOM, or their certificate chain.
---

# PostCurve

PostCurve checks public cryptography for the 2027 P-256 changes and for hybrid
post-quantum key exchange. Use the `postcurve` command-line tool (install from
https://github.com/0xGrimnir/postcurve/releases), or its MCP server
(`postcurve mcp`) if it's connected.

## What changes, and when

| Change | Date | Rule |
|---|---|---|
| Windows | 23 February 2027 | Stops trusting ECDSA P-256 **root** certificates |
| Microsoft Edge (and WebView2) | 15 March 2027 | Stops trusting any CA certificate with a P-256 key |
| Google Chrome | 15 March 2027 | Stops trusting any CA certificate with a P-256 key |

The site's own (leaf) key isn't covered by these cutoffs, but moving it to
P-384 or RSA-3072 is recommended.

## Steps

1. **Check the site.** `postcurve check example.com` (or the `check_site` tool).
   Read the "2027 changes" table first: `blocked` means a browser or Windows
   will warn on the deadline.
2. **Check the rest of the domain** when asked about more than the website:
   `postcurve check --all example.com` covers DNSSEC, CAA, mail (STARTTLS),
   DKIM, OpenID Connect signing keys, SSH, other TLS ports and IKEv2 VPNs.
3. **Find every hostname** for an organization: `postcurve discover --issuers example.com | postcurve check -f -`.
   `--issuers` also shows which CAs issued current certificates and whether their keys are P-256.
4. **Give the fix** for the server the check detected:
   `postcurve fix example.com` (or `--server nginx|apache|caddy|haproxy|iis|go|node|cloudflare|cloudfront|acme`).
   Quote the snippet exactly, with the person's domain in it.
5. **Recheck** after they change anything, and confirm the verdict changed.

## Other jobs

- A chain someone pasted: `postcurve chain chain.pem` (no network needed).
- Keys a developer publishes: `postcurve keys github:USER`, `gitlab:USER`, or an email address for its PGP key.
- Code, configs, keys and binaries in a repository: `postcurve scan .` (`--fail-on warn` for CI).
- An inventory for compliance: `postcurve check --cbom example.com > cbom.cdx.json` (CycloneDX 1.6).
- A report for a client: `postcurve check --md` or `--html` (includes an executive summary).

## How to report results

- Lead with the deadline that applies: Windows (23 February) comes before Chrome and Edge (15 March).
- Say what is affected and what isn't. A P-256 key on the site's own certificate is a recommendation, not a 2027 cutoff.
- "Post-quantum available but not chosen by default" means the server accepts X25519MLKEM768 but prefers a classical group; list ML-KEM first.
- Results are a point-in-time view from one network. Don't call a pass a compliance certification.
