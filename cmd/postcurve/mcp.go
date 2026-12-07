package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/0xGrimnir/postcurve/check"
)

// A Model Context Protocol server over stdio (JSON-RPC 2.0, one message per
// line), so AI assistants can run PostCurve checks as tools.

type rpcReq struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type mcpTool struct {
	Name        string         `json:"name"`
	Title       string         `json:"title,omitempty"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations,omitempty"`
}

func strProp(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

func schema(required []string, props map[string]any) map[string]any {
	return map[string]any{"type": "object", "properties": props, "required": required}
}

var readOnly = map[string]any{"readOnlyHint": true, "openWorldHint": true}

var mcpTools = []mcpTool{
	{"check_site", "Check a website", "Check a domain's HTTPS certificate chain for ECDSA P-256 CA keys (Chrome and Edge distrust them from 15 March 2027) and P-256 roots (Windows distrusts them from 23 February 2027), its own key, TLS versions, key-exchange groups, hybrid post-quantum key exchange (X25519MLKEM768) and HTTP/3.",
		schema([]string{"host"}, map[string]any{"host": strProp("Domain name, like example.com")}), readOnly},
	{"check_domain", "Check a domain beyond HTTPS", "Check DNSSEC algorithms, CAA, mail servers (STARTTLS, P-256 CAs, post-quantum), DKIM key strength, OpenID Connect signing keys, SSH, other TLS ports (465, 587, 636, 993, 995, 8443) and IKEv2 VPN gateways.",
		schema([]string{"host"}, map[string]any{"host": strProp("Domain name, like example.com")}), readOnly},
	{"discover_hostnames", "Find hostnames", "List hostnames under a domain found in Certificate Transparency logs, and which CAs (with their key types) issued its current certificates.",
		schema([]string{"domain"}, map[string]any{"domain": strProp("Registered domain, like example.com")}), readOnly},
	{"check_chain", "Check a certificate chain", "Check a PEM certificate chain for P-256 CAs and roots without connecting anywhere.",
		schema([]string{"pem"}, map[string]any{"pem": strProp("One or more PEM certificates")}), map[string]any{"readOnlyHint": true, "openWorldHint": false}},
	{"check_keys", "Check published keys", "Check the SSH and PGP keys a GitHub or GitLab account publishes, or the PGP key for an email address (Web Key Directory and keys.openpgp.org).",
		schema([]string{"who"}, map[string]any{"who": strProp("github:USER, gitlab:USER or an email address")}), readOnly},
	{"fix_steps", "Get fix steps", "Step-by-step configuration to move off P-256 CAs and keys and turn on post-quantum key exchange, for nginx, apache, caddy, haproxy, iis, go, node, cloudflare, cloudfront or acme (certbot / acme.sh).",
		schema([]string{"server"}, map[string]any{"server": strProp("Server or platform ID"), "host": strProp("Domain to fill into the snippets")}), map[string]any{"readOnlyHint": true, "openWorldHint": false}},
	{"scan_path", "Scan local files", "Scan a local directory or file (code, configs, dependency manifests, keys, certificates, binaries) for P-256 use and missing post-quantum key exchange.",
		schema([]string{"path"}, map[string]any{"path": strProp("File or directory on this machine")}), map[string]any{"readOnlyHint": true, "openWorldHint": false}},
	{"cbom", "Build a CBOM", "Check a domain and return a CycloneDX 1.6 cryptographic bill of materials (CBOM).",
		schema([]string{"host"}, map[string]any{"host": strProp("Domain name, like example.com")}), readOnly},
}

func cmdMCP(ctx context.Context) int {
	ck := newChecker(false, 8*time.Second)
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<20), 8<<20)
	out := json.NewEncoder(os.Stdout)
	reply := func(id json.RawMessage, result any) {
		out.Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
	}
	fail := func(id json.RawMessage, code int, msg string) {
		out.Encode(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": msg}})
	}
	for in.Scan() {
		var req rpcReq
		if err := json.Unmarshal(in.Bytes(), &req); err != nil {
			fail(nil, -32700, "parse error")
			continue
		}
		if req.ID == nil { // notification
			continue
		}
		switch req.Method {
		case "initialize":
			var p struct {
				ProtocolVersion string `json:"protocolVersion"`
			}
			json.Unmarshal(req.Params, &p)
			v := p.ProtocolVersion
			if v == "" {
				v = "2025-06-18"
			}
			reply(req.ID, map[string]any{
				"protocolVersion": v,
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "postcurve", "title": "PostCurve", "version": version},
				"instructions":    "PostCurve checks certificate chains and keys for ECDSA P-256 (Windows distrusts P-256 roots from 23 Feb 2027; Chrome and Edge distrust P-256 CA keys from 15 Mar 2027) and checks hybrid post-quantum key exchange. Use check_site first, then fix_steps for the server it reports.",
			})
		case "ping":
			reply(req.ID, map[string]any{})
		case "tools/list":
			reply(req.ID, map[string]any{"tools": mcpTools})
		case "tools/call":
			var p struct {
				Name      string            `json:"name"`
				Arguments map[string]string `json:"arguments"`
			}
			if err := json.Unmarshal(req.Params, &p); err != nil {
				fail(req.ID, -32602, "invalid params")
				continue
			}
			var res any
			var err error
			if perr := check.Safely("tool "+p.Name, func() { res, err = callTool(ctx, ck, p.Name, p.Arguments) }); perr != nil {
				err = perr
			}
			if err != nil {
				reply(req.ID, map[string]any{"isError": true, "content": []map[string]string{{"type": "text", "text": err.Error()}}})
				continue
			}
			b, _ := json.MarshalIndent(res, "", " ")
			reply(req.ID, map[string]any{"content": []map[string]string{{"type": "text", "text": string(b)}}, "structuredContent": res})
		default:
			fail(req.ID, -32601, "method not found: "+req.Method)
		}
	}
	return 0
}

func callTool(ctx context.Context, ck *check.Checker, name string, a map[string]string) (any, error) {
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	host := func(k string) (string, error) { return check.NormalizeHost(a[k]) }
	switch name {
	case "check_site":
		h, err := host("host")
		if err != nil {
			return nil, err
		}
		return ck.Check(ctx, h), nil
	case "check_domain":
		h, err := host("host")
		if err != nil {
			return nil, err
		}
		return ck.CheckDomain(ctx, h, check.AllDomainChecks), nil
	case "discover_hostnames":
		h, err := host("domain")
		if err != nil {
			return nil, err
		}
		d, err := check.Discover(ctx, h, 500)
		if err != nil {
			return nil, err
		}
		ck.IssuerKeys(ctx, d, 8)
		return d, nil
	case "check_chain":
		return ck.CheckChain(a["pem"])
	case "check_keys":
		who := strings.TrimSpace(a["who"])
		switch {
		case strings.HasPrefix(who, "github:"):
			return ck.CheckAccountKeys(ctx, "github", strings.TrimPrefix(who, "github:"))
		case strings.HasPrefix(who, "gitlab:"):
			return ck.CheckAccountKeys(ctx, "gitlab", strings.TrimPrefix(who, "gitlab:"))
		case strings.Contains(who, "@"):
			return ck.CheckEmailKeys(ctx, who)
		}
		return nil, fmt.Errorf("use github:USER, gitlab:USER or an email address")
	case "fix_steps":
		steps := check.FixSteps(a["server"], a["host"], check.FixNeeds{CA: true, Key: true, PQ: true})
		if len(steps) == 0 {
			return nil, fmt.Errorf("unknown server %q", a["server"])
		}
		return map[string]any{"server": a["server"], "steps": steps}, nil
	case "scan_path":
		return check.ScanPath(a["path"])
	case "cbom":
		h, err := host("host")
		if err != nil {
			return nil, err
		}
		r := ck.Check(ctx, h)
		d := ck.CheckDomain(ctx, h, check.DomainOptions{})
		return check.BuildCBOM([]*check.Result{r}, []*check.DomainReport{d}, version), nil
	}
	return nil, fmt.Errorf("unknown tool %q", name)
}
