package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/0xGrimnir/postcurve/check"
)

func printJSON(v any) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.Encode(v)
}

func readInput(arg string) ([]byte, error) {
	if arg == "" || arg == "-" {
		return io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	}
	return os.ReadFile(arg)
}

func cmdChain(args []string) int {
	fs := flag.NewFlagSet("chain", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "print JSON")
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, "Usage: postcurve chain [--json] [file.pem | -]\n\nChecks a PEM certificate chain (any order) for P-256 CAs and roots without connecting anywhere.\n\n")
		fs.PrintDefaults()
	}
	pos := parseArgs(fs, args)
	in := ""
	if len(pos) > 0 {
		in = pos[0]
	}
	b, err := readInput(in)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	r, err := newChecker(false, 8*time.Second).CheckChain(string(b))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if *asJSON {
		printJSON(r)
	} else {
		printDetail(r)
	}
	if r.Verdict == "fail" {
		return 1
	}
	return 0
}

func cmdKeys(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("keys", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "print JSON")
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, "Usage: postcurve keys [--json] github:USER | gitlab:USER | name@example.com\n\nChecks the SSH and PGP keys an account publishes, or the PGP key for an email address.\n\n")
		fs.PrintDefaults()
	}
	pos := parseArgs(fs, args)
	if len(pos) != 1 {
		fs.Usage()
		return 2
	}
	ck := newChecker(false, 8*time.Second)
	var rep *check.KeysReport
	var err error
	switch who := pos[0]; {
	case strings.HasPrefix(who, "github:"):
		rep, err = ck.CheckAccountKeys(ctx, "github", strings.TrimPrefix(who, "github:"))
	case strings.HasPrefix(who, "gitlab:"):
		rep, err = ck.CheckAccountKeys(ctx, "gitlab", strings.TrimPrefix(who, "gitlab:"))
	case strings.Contains(who, "@"):
		rep, err = ck.CheckEmailKeys(ctx, who)
	default:
		err = fmt.Errorf("use github:USER, gitlab:USER or an email address")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if *asJSON {
		printJSON(rep)
		return 0
	}
	fmt.Printf("%s — %s\n\n", rep.Subject, rep.Summary)
	for _, k := range rep.Keys {
		size := ""
		if k.Bits > 0 {
			size = fmt.Sprintf(" %d-bit", k.Bits)
		}
		fmt.Printf("  %-18s %-12s %s%s  %s\n", k.Source, k.Kind, k.Algorithm, size, k.ID)
	}
	fmt.Println()
	for _, f := range rep.Findings {
		fmt.Printf("  %s %s\n", mark[f.Severity], f.Title)
	}
	if rep.Verdict == "fail" {
		return 1
	}
	return 0
}

func cmdScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "print JSON")
	failOn := fs.String("fail-on", "none", "exit with status 1 if anything is at least: fail | warn | none")
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, "Usage: postcurve scan [--json] [--fail-on warn] [path]\n\nScans source code, configuration, dependency manifests, keys, certificates and\nbinaries for P-256 and missing post-quantum key exchange. Nothing leaves your machine.\n\n")
		fs.PrintDefaults()
	}
	pos := parseArgs(fs, args)
	root := "."
	if len(pos) > 0 {
		root = pos[0]
	}
	rep, err := check.ScanPath(root)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if *asJSON {
		printJSON(rep)
	} else {
		for _, h := range rep.Hits {
			loc := h.File
			if h.Line > 0 {
				loc = fmt.Sprintf("%s:%d", h.File, h.Line)
			}
			fmt.Printf("%s %-5s %s\n    %s\n", mark[h.Severity], h.Severity, h.Title, loc)
			if h.Match != "" {
				fmt.Printf("    %s\n", h.Match)
			}
		}
		fmt.Printf("\n%d files scanned: %d fail, %d warn, %d info, %d post-quantum.\n", rep.Files, rep.Counts["fail"], rep.Counts["warn"], rep.Counts["info"], rep.Counts["pass"])
	}
	if (*failOn == "fail" && rep.Counts["fail"] > 0) || (*failOn == "warn" && rep.Counts["fail"]+rep.Counts["warn"] > 0) {
		return 1
	}
	return 0
}

func cmdFix(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("fix", flag.ExitOnError)
	server := fs.String("server", "", "server or platform: nginx, apache, caddy, haproxy, iis, go, node, cloudflare, cloudfront, acme (default: detected)")
	all := fs.Bool("all", false, "show every step, not only what the check found")
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, "Usage: postcurve fix [--server nginx] [--all] domain\n\nChecks the domain, then prints the steps to fix what it found for your server.\n\n")
		fs.PrintDefaults()
	}
	pos := parseArgs(fs, args)
	if len(pos) != 1 {
		fs.Usage()
		return 2
	}
	host, err := check.NormalizeHost(pos[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	need := check.FixNeeds{CA: true, Key: true, PQ: true}
	sv := *server
	if !*all || sv == "" {
		r := newChecker(false, 8*time.Second).Check(ctx, host)
		if r.Verdict == "error" {
			fmt.Fprintln(os.Stderr, r.Summary, r.Error)
			return 1
		}
		if !*all {
			need = check.NeedsFor(r)
		}
		if sv == "" {
			sv = check.DefaultFixServer(r, need)
		}
	}
	steps := check.FixSteps(sv, host, need)
	if !need.CA && !need.Key && !need.PQ {
		fmt.Println(host, "has nothing to fix. Use --all to see the steps anyway.")
		return 0
	}
	if len(steps) == 0 {
		fmt.Fprintln(os.Stderr, "unknown server; choose one of: nginx, apache, caddy, haproxy, iis, go, node, cloudflare, cloudfront, acme")
		return 2
	}
	fmt.Printf("Fixes for %s on %s\n\n", host, sv)
	for i, st := range steps {
		fmt.Printf("%d. %s\n   %s\n", i+1, st.Title, st.Text)
		if st.Code != "" {
			fmt.Printf("\n%s\n", indent(st.Code, "     "))
		}
		fmt.Println()
	}
	return 0
}

func indent(s, pre string) string {
	return pre + strings.ReplaceAll(s, "\n", "\n"+pre)
}

func cmdVerify(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	jwksArg := fs.String("jwks", "https://api.postcurve.dev/.well-known/jwks.json", "key set URL or file")
	fs.Usage = func() {
		fmt.Fprint(os.Stderr, "Usage: postcurve verify [--jwks URL|file] result.jws\n\nChecks that a signed result really came from the PostCurve API and hasn't been changed.\n\n")
		fs.PrintDefaults()
	}
	pos := parseArgs(fs, args)
	in := ""
	if len(pos) > 0 {
		in = pos[0]
	}
	jws, err := readInput(in)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	var jwks []byte
	if strings.HasPrefix(*jwksArg, "https://") {
		req, _ := http.NewRequestWithContext(ctx, "GET", *jwksArg, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			fmt.Fprintln(os.Stderr, "couldn't fetch the key set:", err)
			return 2
		}
		jwks, _ = io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
	} else if jwks, err = os.ReadFile(*jwksArg); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	a, err := check.VerifyJWS(string(jws), jwks)
	if err != nil {
		fmt.Println("✗ Not valid:", err)
		return 1
	}
	var r struct {
		Verdict, Summary string
	}
	json.Unmarshal(a.Result, &r)
	fmt.Printf("✓ Valid signature from %s\n  %s check of %s, signed %s\n  Verdict: %s. %s\n", a.Issuer, a.Kind, a.Subject,
		time.Unix(a.IssuedAt, 0).UTC().Format("2 Jan 2006 15:04 MST"), r.Verdict, r.Summary)
	return 0
}
