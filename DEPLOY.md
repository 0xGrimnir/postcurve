# Deploying PostCurve

PostCurve has two parts:

- **The website** (`site/`): plain files that any static host can serve.
- **The API** (`cmd/postcurve-api`): a small Go service in a container. It runs on any host that can run Docker; this guide uses Fly.io.

## API on Fly.io

1. Install the Fly CLI.
   - Windows: `iwr https://fly.io/install.ps1 -useb | iex`
   - macOS/Linux: `curl -L https://fly.io/install.sh | sh`
2. Log in: `fly auth login`
3. In the repository root, edit `fly.toml`:
   - `app`: a unique name for your app
   - `ALLOWED_ORIGINS`: your website's address or addresses
4. Create the app, the data volume and the admin secret, then deploy:
   ```
   fly apps create <app-name>
   fly volumes create ccdata --region ord --size 1
   fly secrets set ADMIN_TOKEN=<long-random-string>
   fly deploy
   ```
5. Give the API its own address:
   - Run `fly certs add api.<your-domain>`.
   - Add a DNS **CNAME** record with host `api` pointing to `<app-name>.fly.dev`.
   - Run `fly certs check api.<your-domain>` until the certificate is issued.

### Environment variables

| Variable | Default | Purpose |
|---|---|---|
| `ALLOWED_ORIGINS` | `*` | Origins allowed to call the API from a browser |
| `DATA_DIR` | `./data` | Where interest-form submissions are stored |
| `ADMIN_TOKEN` | (none) | Bearer token for `GET /api/admin/interest` |
| `TRUST_PROXY_HEADER` | (none) | A client-IP header set by the proxy in front of the API, which clients can't forge. Set to `Fly-Client-IP` on Fly (already in `fly.toml`). Leave it empty when the API is reached directly: rate limits then use the connection's own address. |
| `API_ISSUER` | `https://api.postcurve.dev` | Issuer named in signed results |
| `SITE_URL` | `https://postcurve.dev` | Website linked from printable reports |
| `GITHUB_URL`, `GITLAB_URL` | github.com, gitlab.com | For key checks against GitHub Enterprise or self-managed GitLab |
| `CT_SOURCE` | `https://crt.sh/` | Certificate Transparency search endpoint |
| `POSTCURVE_RESOLVER` | from `/etc/resolv.conf` | DNS resolver for the DNSSEC queries |

Never put `TRUST_PROXY_HEADER` on a server that clients can reach without going through that proxy: anyone could then choose their own address and skip rate limits.

Mail checks need outbound port 25. Many hosts block it, and when they do, the mail section reports that the servers couldn't be reached.

## Website

1. Edit `site/config.js`: `apiBase`, `siteUrl`, `contactEmail`, `repoUrl`.
2. Upload the **contents** of `site/` to any static host.
