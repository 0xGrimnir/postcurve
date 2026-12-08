// Command postcurve checks domains for P-256 CA exposure and post-quantum
// readiness from your own machine.
//
//	postcurve check example.com shop.example.com
//	postcurve check -f domains.txt --csv > results.csv
//	postcurve check --all example.com
//	postcurve discover --issuers example.com
//	postcurve scan ./my-repo
//	postcurve mcp
package main

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/0xGrimnir/postcurve/check"
)

var version = "dev"

const usage = `PostCurve — certificate and post-quantum readiness checks.

Usage:
  postcurve check [flags] [domain ...]   Check domains (HTTPS; --domain or --all for DNSSEC, CAA, mail,
                                         DKIM, signing keys, SSH, other TLS ports and VPN)
  postcurve discover [--issuers] domain  List hostnames (and issuing CAs) from Certificate Transparency logs
  postcurve chain [file.pem | -]         Check a certificate chain you paste or save, without connecting
  postcurve keys github:USER | gitlab:USER | EMAIL
                                         Check published SSH and PGP keys
  postcurve scan [path]                  Scan code, configs, keys, certificates and binaries locally
  postcurve fix [--server S] domain      Show step-by-step fixes for a domain's server
  postcurve verify result.jws            Verify a signed result from the PostCurve API
  postcurve mcp                          Run as an MCP server (stdio) for AI assistants
  postcurve version

Run "postcurve <command> -h" for flags.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	var code int
	switch os.Args[1] {
	case "check":
		code = cmdCheck(ctx, os.Args[2:])
	case "discover":
		code = cmdDiscover(ctx, os.Args[2:])
	case "chain":
		code = cmdChain(os.Args[2:])
	case "keys":
		code = cmdKeys(ctx, os.Args[2:])
	case "scan":
		code = cmdScan(os.Args[2:])
	case "fix":
		code = cmdFix(ctx, os.Args[2:])
	case "verify":
		code = cmdVerify(ctx, os.Args[2:])
	case "mcp":
		code = cmdMCP(ctx)
	case "version", "--version", "-v":
		fmt.Println("postcurve", version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		code = 2
	}
	os.Exit(code)
}

func newChecker(allowPrivate bool, timeout time.Duration) *check.Checker {
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if extra := os.Getenv("POSTCURVE_EXTRA_ROOTS"); extra != "" {
		if pem, err := os.ReadFile(extra); err == nil {
			roots.AppendCertsFromPEM(pem)
		}
	}
	ck := check.New(roots, &check.Guard{AllowPrivate: allowPrivate, Resolver: net.DefaultResolver})
	ck.Timeout = timeout
	if p := os.Getenv("POSTCURVE_PORT"); p != "" {
		ck.Port = p
	}
	return ck
}

// readHosts reads domains from args and/or a file (one per line, or CSV
// "rank,domain"; # comments allowed). It returns hosts with their rank.
func readHosts(args []string, file string, exclude map[string]bool) ([]check.Summary, error) {
	var out []check.Summary
	seen := map[string]bool{}
	add := func(raw string, rank int) {
		h, err := check.NormalizeHost(raw)
		if err != nil {
			fmt.Fprintf(os.Stderr, "skipping %q: %v\n", raw, err)
			return
		}
		if seen[h] || exclude[h] {
			return
		}
		seen[h] = true
		out = append(out, check.Summary{Host: h, Rank: rank})
	}
	for _, a := range args {
		add(a, 0)
	}
	if file != "" {
		var r io.Reader
		if file == "-" {
			r = os.Stdin
		} else {
			f, err := os.Open(file)
			if err != nil {
				return nil, err
			}
			defer f.Close()
			r = f
		}
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			rank := 0
			if i := strings.IndexByte(line, ','); i >= 0 {
				rank, _ = strconv.Atoi(strings.TrimSpace(line[:i]))
				line = strings.TrimSpace(line[i+1:])
			}
			add(line, rank)
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// run checks hosts with n workers and calls emit in completion order.
func run(ctx context.Context, ck *check.Checker, hosts []check.Summary, n int, emit func(int, *check.Result)) {
	var wg sync.WaitGroup
	work := make(chan int)
	var mu sync.Mutex
	for w := 0; w < n; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range work {
				c, cancel := context.WithTimeout(ctx, 45*time.Second)
				var res *check.Result
				if err := check.Safely("check of "+hosts[i].Host, func() { res = ck.Check(c, hosts[i].Host) }); err != nil || res == nil {
					res = &check.Result{Host: hosts[i].Host, Verdict: "error", Summary: "We couldn't check this host.", Error: "the check failed unexpectedly", Findings: []check.Finding{}}
				}
				cancel()
				mu.Lock()
				emit(i, res)
				mu.Unlock()
			}
		}()
	}
	for i := range hosts {
		select {
		case work <- i:
		case <-ctx.Done():
		}
		if ctx.Err() != nil {
			break
		}
	}
	close(work)
	wg.Wait()
}

func pqText(b *bool) string {
	switch {
	case b == nil:
		return "unknown"
	case *b:
		return "yes"
	}
	return "no"
}

func cmdCheck(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	file := fs.String("f", "", "read domains from a file (one per line, or rank,domain CSV; - for stdin)")
	asJSON := fs.Bool("json", false, "print full JSON results")
	asCSV := fs.Bool("csv", false, "print CSV")
	domain := fs.Bool("domain", false, "also check DNSSEC, CAA, mail servers, DKIM and login signing keys")
	ssh := fs.Bool("ssh", false, "also read the SSH server's offer on port 22 (implies --domain)")
	ports := fs.Bool("ports", false, "also check TLS on ports 465, 587, 636, 993, 995 and 8443 (implies --domain)")
	vpn := fs.Bool("vpn", false, "also probe IKEv2 VPN gateways at common names (implies --domain)")
	all := fs.Bool("all", false, "every check: --domain --ssh --ports --vpn")
	asMD := fs.Bool("md", false, "print a Markdown report with an executive summary")
	asHTML := fs.Bool("html", false, "print a printable HTML report")
	asCBOM := fs.Bool("cbom", false, "print a CycloneDX 1.6 cryptographic bill of materials (CBOM)")
	outFile := fs.String("out", "", "write the output to this file (UTF-8) instead of the screen")
	pdfFile := fs.String("pdf", "", "save the report as a PDF to this file (uses Microsoft Edge or Google Chrome)")
	conc := fs.Int("concurrency", 8, "domains checked at once")
	failOn := fs.String("fail-on", "none", "exit with status 1 if any domain is: p256ca | warn | fail | none")
	timeout := fs.Duration("timeout", 8*time.Second, "per-connection timeout")
	allowPrivate := fs.Bool("allow-private", false, "allow private and internal addresses (for checking your own network)")
	fs.Usage = func() { fmt.Fprint(os.Stderr, "Usage: postcurve check [flags] [domain ...]\n\n"); fs.PrintDefaults() }
	pos := parseArgs(fs, args)
	if *all {
		*ssh, *ports, *vpn = true, true, true
	}
	if *ssh || *ports || *vpn {
		*domain = true
	}
	var htmlTemp string
	if *pdfFile != "" {
		*asHTML = true
		f, err := os.CreateTemp("", "postcurve-*.html")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		htmlTemp = f.Name()
		f.Close()
		*outFile = htmlTemp
		defer os.Remove(htmlTemp)
	}
	if *outFile != "" {
		f, err := os.Create(*outFile)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		stdout := os.Stdout
		os.Stdout = f
		defer func() {
			f.Close()
			os.Stdout = stdout
			if htmlTemp != "" {
				if err := printPDF(htmlTemp, *pdfFile); err != nil {
					fmt.Fprintln(os.Stderr, "Couldn't make the PDF:", err)
					keep := strings.TrimSuffix(*pdfFile, ".pdf") + ".html"
					if b, rerr := os.ReadFile(htmlTemp); rerr == nil && os.WriteFile(keep, b, 0o644) == nil {
						fmt.Fprintln(os.Stderr, "Saved the report as", keep, "instead: open it in a browser and choose Print, then Save as PDF.")
					}
					return
				}
				fmt.Fprintln(os.Stderr, "Saved", *pdfFile)
			}
		}()
	}
	quiet := *asJSON || *asCSV || *asMD || *asHTML || *asCBOM

	hosts, err := readHosts(pos, *file, nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if len(hosts) == 0 {
		fs.Usage()
		return 2
	}
	ck := newChecker(*allowPrivate, *timeout)
	results := make([]*check.Result, len(hosts))
	done := 0
	run(ctx, ck, hosts, max(1, *conc), func(i int, r *check.Result) {
		results[i] = r
		done++
		if len(hosts) > 1 && !quiet {
			fmt.Fprintf(os.Stderr, "\r%d/%d checked", done, len(hosts))
		}
	})
	if len(hosts) > 1 && !quiet {
		fmt.Fprint(os.Stderr, "\r                    \r")
	}
	var domains []*check.DomainReport
	if *domain {
		for _, h := range hosts {
			c, cancel := context.WithTimeout(ctx, 90*time.Second)
			domains = append(domains, ck.CheckDomain(c, h.Host, check.DomainOptions{SSH: *ssh, Services: *ports, VPN: *vpn}))
			cancel()
		}
	}

	switch {
	case *asMD:
		fmt.Print(check.ReportMarkdown(results, domains, "https://postcurve.dev"))
	case *asHTML:
		h, err := check.ReportHTML(results, domains, "https://postcurve.dev")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		fmt.Print(h)
	case *asCBOM:
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(check.BuildCBOM(results, domains, version))
	case *asJSON:
		type out struct {
			HTTPS  *check.Result       `json:"https"`
			Domain *check.DomainReport `json:"domain,omitempty"`
		}
		var list []out
		for i, r := range results {
			o := out{HTTPS: r}
			if domains != nil {
				o.Domain = domains[i]
			}
			list = append(list, o)
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(list)
	case *asCSV:
		w := csv.NewWriter(os.Stdout)
		head := []string{"host", "verdict", "p256_ca", "p256_cas", "windows_root", "hybrid_pq", "default_group", "leaf_key", "issuer", "issuer_org", "cdn", "tls", "error"}
		if domains != nil {
			head = append(head, "dnssec", "caa", "mail", "dkim", "signing_keys", "ssh", "services", "vpn")
		}
		w.Write(head)
		for i, r := range results {
			s := check.Summarize(r)
			row := []string{s.Host, s.Verdict, s.P256CA, strings.Join(s.P256CAs, "; "), s.WinRoot, pqText(s.HybridPQ), s.Group, s.LeafKey, s.Issuer, s.IssuerOrg, s.CDN, s.TLS, s.Error}
			if domains != nil {
				st := map[string]string{}
				for _, sec := range domains[i].Sections {
					st[sec.ID] = sec.Status + ": " + sec.Summary
				}
				row = append(row, st["dnssec"], st["caa"], st["mail"], st["dkim"], st["signing"], st["ssh"], st["services"], st["vpn"])
			}
			w.Write(row)
		}
		w.Flush()
	default:
		if len(results) == 1 {
			printDetail(results[0])
		} else {
			tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
			fmt.Fprintln(tw, "HOST\tVERDICT\tP-256 CA\tWINDOWS ROOT\tPQ KEY EXCHANGE\tYOUR KEY\tISSUER")
			for _, r := range results {
				s := check.Summarize(r)
				if s.Verdict == "error" {
					fmt.Fprintf(tw, "%s\terror\t-\t-\t-\t-\t%s\n", s.Host, s.Error)
					continue
				}
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", s.Host, s.Verdict, s.P256CA, s.WinRoot, pqText(s.HybridPQ), s.LeafKey, s.Issuer)
			}
			tw.Flush()
		}
		for _, d := range domains {
			printDomain(d)
		}
	}
	return exitFor(results, domains, *failOn)
}

func exitFor(results []*check.Result, domains []*check.DomainReport, failOn string) int {
	for _, r := range results {
		switch failOn {
		case "p256ca":
			if r.P256CA == "affected" {
				return 1
			}
		case "fail":
			if r.Verdict == "fail" || r.Verdict == "error" {
				return 1
			}
		case "warn":
			if r.Verdict != "pass" {
				return 1
			}
		}
	}
	if failOn == "fail" || failOn == "warn" {
		for _, d := range domains {
			for _, s := range d.Sections {
				if s.Status == "fail" || (failOn == "warn" && s.Status == "warn") {
					return 1
				}
			}
		}
	}
	return 0
}

var mark = map[string]string{"fail": "✗", "warn": "!", "pass": "✓", "info": "·", "error": "✗"}

func printDetail(r *check.Result) {
	fmt.Printf("%s — %s\n", r.Host, strings.ToUpper(r.Verdict[:1])+r.Verdict[1:])
	if r.Error != "" {
		fmt.Printf("  %s %s\n", r.Summary, r.Error)
		return
	}
	fmt.Printf("  %s  %s  %s\n", r.IP, r.TLSVer, firstNonEmpty(r.CDN, r.Server))
	if len(r.Versions) > 0 {
		fmt.Printf("  Accepts %s", strings.Join(r.Versions, ", "))
		if r.DefaultGroup != "" {
			fmt.Printf("; a browser-style handshake gets %s", r.DefaultGroup)
		}
		if r.HTTP3 != nil && r.HTTP3.Group != "" {
			fmt.Printf("; HTTP/3 gets %s", r.HTTP3.Group)
		}
		fmt.Println()
	}
	fmt.Println()
	if len(r.Platforms) > 0 {
		fmt.Println("  2027 changes")
		for _, p := range r.Platforms {
			fmt.Printf("    %-16s %s  %s\n", p.Name, p.Date, p.Status)
		}
		fmt.Println()
	}
	path := r.Served
	if len(r.Paths) > 0 {
		path = r.Paths[0]
	}
	fmt.Println("  Chain of trust")
	for i, c := range path {
		role := "CA"
		if i == 0 {
			role = "site"
		}
		flag := ""
		if i > 0 && c.IsP256 {
			flag = "  ← P-256 CA key"
		}
		fmt.Printf("    %-5s %-40s %s%s\n", role, c.Subject, c.KeyType, flag)
	}
	fmt.Println()
	for _, f := range r.Findings {
		fmt.Printf("  %s %s\n", mark[f.Severity], f.Title)
		if f.Severity != "pass" {
			for _, x := range f.Fix {
				fmt.Printf("      - %s\n", strings.ReplaceAll(x, "`", ""))
			}
		}
	}
}

func printDomain(d *check.DomainReport) {
	fmt.Printf("\n%s — beyond HTTPS (zone %s)\n", d.Host, d.Zone)
	for _, s := range d.Sections {
		fmt.Printf("  %s %-38s %s\n", mark[s.Status], s.Title, s.Summary)
		for _, f := range s.Findings {
			if f.Severity == "warn" || f.Severity == "fail" {
				fmt.Printf("      %s %s\n", mark[f.Severity], f.Title)
			}
		}
	}
}

func firstNonEmpty(a ...string) string {
	for _, s := range a {
		if s != "" {
			return s
		}
	}
	return ""
}

func cmdDiscover(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("discover", flag.ExitOnError)
	limit := fs.Int("limit", 1000, "maximum names to print")
	issuers := fs.Bool("issuers", false, "also list the CAs that issued current certificates, and their key types (printed to stderr)")
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, "Usage: postcurve discover [--limit N] domain\n\nLists hostnames under domain found in Certificate Transparency logs.\nPipe into a check:  postcurve discover example.com | postcurve check -f -\n\n")
		fs.PrintDefaults()
	}
	pos := parseArgs(fs, args)
	if len(pos) != 1 {
		fs.Usage()
		return 2
	}
	d, err := check.Discover(ctx, pos[0], *limit)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	for _, n := range d.Names {
		fmt.Println(n)
	}
	if *issuers {
		newChecker(false, 8*time.Second).IssuerKeys(ctx, d, 8)
		fmt.Fprintln(os.Stderr, "\nIssuing CAs (current certificates):")
		for _, is := range d.Issuers {
			flag := ""
			if is.IsP256 {
				flag = "  ← P-256 CA key"
			}
			fmt.Fprintf(os.Stderr, "  %5d  %-40s %s%s\n", is.Certs, is.Name, firstNonEmpty(is.KeyType, "?"), flag)
		}
	}
	if d.Truncated {
		fmt.Fprintf(os.Stderr, "(%d of %d shown; raise --limit)\n", len(d.Names), d.Total)
	}
	return 0
}

func round1(f float64) float64 { return float64(int(f*10+0.5)) / 10 }

// parseArgs lets flags appear before or after positional arguments.
func parseArgs(fs *flag.FlagSet, args []string) []string {
	var pos []string
	for {
		fs.Parse(args)
		if fs.NArg() == 0 {
			return pos
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
}
