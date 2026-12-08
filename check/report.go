package check

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"html/template"
	"math"
	"sort"
	"strings"
	"time"
)

// Client-ready reports (Markdown and printable HTML) with an executive summary.

// ExecSummary counts endpoints by readiness.
type ExecSummary struct {
	Endpoints   int `json:"endpoints"`
	Blocked     int `json:"blocked"`     // chain will be distrusted (P-256 CA or root)
	AtRisk      int `json:"atRisk"`      // an alternative path is affected
	PQDefault   int `json:"pqDefault"`   // browser-style handshake chose a PQ group
	PQAvailable int `json:"pqAvailable"` // PQ accepted, but not chosen by default
	Classical   int `json:"classical"`   // no PQ key exchange
	Errors      int `json:"errors"`
}

// SummarizeResults counts results for an executive summary.
func SummarizeResults(results []*Result) ExecSummary {
	var s ExecSummary
	for _, r := range results {
		if r == nil {
			continue
		}
		s.Endpoints++
		if r.Verdict == "error" {
			s.Errors++
			continue
		}
		win, _ := rootP256(r.Paths)
		switch {
		case r.P256CA == "affected" || win == "affected":
			s.Blocked++
		case r.P256CA == "at-risk" || win == "at-risk":
			s.AtRisk++
		}
		switch {
		case r.HybridPQ != nil && *r.HybridPQ && (r.DefaultPQ == nil || *r.DefaultPQ):
			s.PQDefault++
		case r.HybridPQ != nil && *r.HybridPQ:
			s.PQAvailable++
		default:
			s.Classical++
		}
	}
	return s
}

type reportFinding struct {
	Host, Area, Severity, Priority, Title, Detail string
	Fix                                           []string
}

var priorityOf = map[string]string{"fail": "Fix now", "warn": "Upgrade", "info": "Note"}

func collectFindings(results []*Result, domains []*DomainReport) []reportFinding {
	var out []reportFinding
	for _, r := range results {
		if r == nil {
			continue
		}
		if r.Verdict == "error" {
			out = append(out, reportFinding{Host: r.Host, Area: "HTTPS", Severity: "info", Priority: "Couldn't check", Title: r.Summary, Detail: r.Error})
			continue
		}
		for _, f := range r.Findings {
			if f.Severity == "pass" {
				continue
			}
			out = append(out, reportFinding{r.Host, "HTTPS", f.Severity, priorityOf[f.Severity], strings.ReplaceAll(f.Title, "`", ""), strings.ReplaceAll(f.Detail, "`", ""), f.Fix})
		}
	}
	for _, d := range domains {
		if d == nil {
			continue
		}
		for _, s := range d.Sections {
			for _, f := range s.Findings {
				if f.Severity != "fail" && f.Severity != "warn" {
					continue
				}
				out = append(out, reportFinding{d.Host, s.Title, f.Severity, priorityOf[f.Severity], strings.ReplaceAll(f.Title, "`", ""), strings.ReplaceAll(f.Detail, "`", ""), f.Fix})
			}
		}
	}
	rank := map[string]int{"fail": 0, "warn": 1, "info": 2}
	sort.SliceStable(out, func(i, j int) bool { return rank[out[i].Severity] < rank[out[j].Severity] })
	return out
}

func pct(n, d int) string {
	if d == 0 {
		return "0%"
	}
	return fmt.Sprintf("%d%%", (n*100+d/2)/d)
}

// ReportMarkdown renders a report for one or more hosts.
func ReportMarkdown(results []*Result, domains []*DomainReport, site string) string {
	var b strings.Builder
	s := SummarizeResults(results)
	title := "PostCurve report"
	if len(results) == 1 && results[0] != nil {
		title += ": " + results[0].Host
	}
	fmt.Fprintf(&b, "# %s\n\nChecked %s.\n\n", title, time.Now().UTC().Format("2 January 2006, 15:04 MST"))
	b.WriteString("## Executive summary\n\n")
	ok := s.Endpoints - s.Errors
	fmt.Fprintf(&b, "- **%d of %d** sites chain to a CA or root that Windows (23 February 2027) or Chrome and Edge (15 March 2027) will stop trusting.\n", s.Blocked, ok)
	if s.AtRisk > 0 {
		fmt.Fprintf(&b, "- **%d** more have an alternative trust path that's affected.\n", s.AtRisk)
	}
	fmt.Fprintf(&b, "- **%s** (%d of %d) use post-quantum key exchange by default; %d accept it but don't choose it; %d are classical only.\n", pct(s.PQDefault, ok), s.PQDefault, ok, s.PQAvailable, s.Classical)
	if s.Errors > 0 {
		fmt.Fprintf(&b, "- %d couldn't be checked.\n", s.Errors)
	}
	b.WriteString("\n| Change | Date | Rule |\n|---|---|---|\n| Windows | 23 February 2027 | Stops trusting ECDSA P-256 root certificates |\n| Microsoft Edge (and WebView2) | 15 March 2027 | Stops trusting any CA certificate with a P-256 key |\n| Google Chrome | 15 March 2027 | Stops trusting any CA certificate with a P-256 key |\n\n")

	if len(results) > 1 {
		b.WriteString("## Sites\n\n| Site | Verdict | Windows | Chrome / Edge | Post-quantum | Site key |\n|---|---|---|---|---|---|\n")
		for _, r := range results {
			if r == nil {
				continue
			}
			if r.Verdict == "error" {
				fmt.Fprintf(&b, "| %s | couldn't check | | | | %s |\n", mdc(r.Host), mdc(r.Error))
				continue
			}
			win, chrome := "", ""
			for _, p := range r.Platforms {
				if p.Name == "Windows" {
					win = p.Status
				}
				if p.Name == "Google Chrome" {
					chrome = p.Status
				}
			}
			key := ""
			if len(r.Served) > 0 {
				key = r.Served[0].KeyType
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n", mdc(r.Host), r.Verdict, win, chrome, pqLabel(r), key)
		}
		b.WriteString("\n")
	} else if len(results) == 1 && results[0] != nil && results[0].Verdict != "error" {
		r := results[0]
		path := r.Served
		if len(r.Paths) > 0 {
			path = r.Paths[0]
		}
		b.WriteString("## Chain of trust\n\n| Position | Certificate | Key |\n|---|---|---|\n")
		for i, c := range path {
			role := "Site certificate"
			if i > 0 {
				role = "Intermediate CA"
				if c.SelfSigned || i == len(path)-1 {
					role = "Root CA"
				}
			}
			flag := ""
			if i > 0 && c.IsP256 {
				flag = " (P-256 CA key)"
			}
			fmt.Fprintf(&b, "| %s | %s | %s%s |\n", role, mdc(c.Subject), c.KeyType, flag)
		}
		fmt.Fprintf(&b, "\nConnection: %s. Key exchange: %s.", r.TLSVer, pqLabel(r))
		if r.HTTP3 != nil && r.HTTP3.Group != "" {
			fmt.Fprintf(&b, " HTTP/3: %s.", r.HTTP3.Group)
		}
		b.WriteString("\n\n")
	}

	fs := collectFindings(results, domains)
	b.WriteString("## Findings by priority\n\n")
	if len(fs) == 0 {
		b.WriteString("Nothing to fix.\n\n")
	}
	for _, f := range fs {
		fmt.Fprintf(&b, "- **%s — %s** (%s, %s). %s\n", f.Priority, f.Title, f.Host, f.Area, f.Detail)
		if f.Severity != "info" {
			for _, x := range f.Fix {
				fmt.Fprintf(&b, "  - %s\n", strings.ReplaceAll(x, "`", ""))
			}
		}
	}
	fmt.Fprintf(&b, "\n## Method and limits\n\nPostCurve connects the way a browser would, builds the trust path to public roots, and offers the same key shares Chrome does. Results are a point-in-time view from one network; CDNs and load balancers can answer differently elsewhere. \"Ready\" means ready for the announced 2027 changes, not a compliance certification.\n\n---\nGenerated by PostCurve (%s), a free and open-source certificate and post-quantum readiness checker.\n", site)
	return b.String()
}

func mdc(s string) string { return strings.ReplaceAll(strings.ReplaceAll(s, "|", "\\|"), "\n", " ") }

func pqLabel(r *Result) string {
	switch {
	case r.HybridPQ == nil:
		return "unknown"
	case *r.HybridPQ && r.DefaultPQ != nil && !*r.DefaultPQ:
		return "available, not default (" + r.DefaultGroup + ")"
	case *r.HybridPQ:
		return "X25519MLKEM768"
	case r.DefaultGroup != "":
		return "classical only (" + r.DefaultGroup + ")"
	}
	return "classical only"
}

// ---------- Printable report ----------

type chainRow struct {
	Role, Subject, Key, Flag string
	Bad                      bool
}

type certRow struct {
	Subject, Expires, SHA256 string
}

type ledgerRow struct {
	Title, Status, Summary string
}

type hostView struct {
	R        *Result
	Verdict  string
	Chain    []chainRow
	Certs    []certRow
	Conn     [][2]string
	Ledger   []ledgerRow
	Win, Web string // platform statuses
	PQ       string // On | Not default | Off | Unknown
	PQClass  string
	Fails    int
	Warns    int
	Timeline timeline
}

// timeline places today and the two cutoffs on a line, for a small SVG.
type timeline struct {
	TodayX, WinX, WebX float64
	WinClass, WebClass string
	Today              string
	Ticks              []tick
}

type tick struct {
	X     float64
	Label string
}

var statusWord = map[string]string{"blocked": "Will warn", "at-risk": "At risk", "ok": "Keeps trusting", "unknown": "Unknown",
	"fail": "Fix now", "warn": "Upgrade", "pass": "Ready", "info": "Note", "error": "Couldn't check", "skipped": "Skipped"}

var verdictWord = map[string]string{"fail": "Action needed", "warn": "Ready, with upgrades", "pass": "Ready", "error": "Couldn't check"}

func firstOf(xs ...string) string {
	for _, x := range xs {
		if x != "" {
			return x
		}
	}
	return ""
}

func pqWord(r *Result) string {
	switch {
	case r.HybridPQ == nil:
		return "Unknown"
	case *r.HybridPQ && r.DefaultPQ != nil && !*r.DefaultPQ:
		return "Not default"
	case *r.HybridPQ:
		return "On"
	}
	return "Off"
}

func statusClass(platform string) string {
	return map[string]string{"blocked": "fail", "at-risk": "warn", "ok": "pass"}[platform]
}

func buildView(r *Result, domains []*DomainReport, now time.Time) hostView {
	v := hostView{R: r, Verdict: firstOf(verdictWord[r.Verdict], r.Verdict)}
	if r.Verdict == "error" {
		return v
	}
	path := r.Served
	if len(r.Paths) > 0 {
		path = r.Paths[0]
	}
	for i, c := range path {
		row := chainRow{Role: "Your certificate", Subject: c.Subject, Key: c.KeyType}
		if i > 0 {
			row.Role = "Intermediate CA"
			if c.SelfSigned || i == len(path)-1 {
				row.Role = "Root CA"
			}
			if c.IsP256 {
				row.Bad = true
				row.Flag = "P-256 CA key. Chrome and Edge stop trusting it on 15 March 2027."
				if row.Role == "Root CA" {
					row.Flag = "P-256 root. Windows stops trusting it on 23 February 2027; Chrome and Edge on 15 March."
				}
			}
		} else if c.IsP256 {
			row.Flag = "P-256 key on your own certificate. Not covered by the 2027 cutoffs, but worth replacing."
		}
		v.Chain = append(v.Chain, row)
		v.Certs = append(v.Certs, certRow{c.Subject, c.NotAfter.UTC().Format("2 Jan 2006"), c.SHA256})
	}
	if len(r.Versions) > 0 {
		v.Conn = append(v.Conn, [2]string{"Protocol versions", strings.Join(r.Versions, ", ")})
	}
	if r.DefaultGroup != "" {
		g := r.DefaultGroup
		if r.HRR {
			g += ", after a HelloRetryRequest"
		}
		v.Conn = append(v.Conn, [2]string{"A browser-style handshake gets", g})
	}
	if len(r.Groups) > 0 {
		v.Conn = append(v.Conn, [2]string{"Key-exchange groups accepted", strings.Join(r.Groups, ", ")})
	}
	if h := r.HTTP3; h != nil {
		t := "not offered"
		switch {
		case h.Group != "":
			t = h.Group
		case h.Reached:
			t = firstOf(h.Closed, h.Error, "answered")
		case h.Advertised:
			t = "advertised, but no answer on UDP 443"
		}
		v.Conn = append(v.Conn, [2]string{"HTTP/3 (QUIC)", t})
	}
	if s := firstOf(r.CDN, r.Server); s != "" {
		v.Conn = append(v.Conn, [2]string{"Served by", s})
	}
	if r.IP != "" {
		v.Conn = append(v.Conn, [2]string{"Address", r.IP})
	}
	v.PQ = pqWord(r)
	v.PQClass = map[string]string{"On": "pass", "Not default": "warn", "Off": "warn"}[v.PQ]
	for _, p := range r.Platforms {
		switch p.Name {
		case "Windows":
			v.Win = p.Status
		case "Google Chrome":
			v.Web = p.Status
		}
	}
	count := func(fs []Finding) {
		for _, f := range fs {
			switch f.Severity {
			case "fail":
				v.Fails++
			case "warn":
				v.Warns++
			}
		}
	}
	count(r.Findings)
	for _, d := range domains {
		if d != nil && d.Host == r.Host {
			for _, s := range d.Sections {
				v.Ledger = append(v.Ledger, ledgerRow{s.Title, s.Status, s.Summary})
				count(s.Findings)
			}
		}
	}
	v.Timeline = makeTimeline(now, v.Win, v.Web)
	return v
}

var (
	cutWindows, _ = time.Parse("2006-01-02", DateWindows)
	cutChrome, _  = time.Parse("2006-01-02", DateChrome)
)

func makeTimeline(now time.Time, win, web string) timeline {
	// The line runs from today (or a month before the first cutoff, if today
	// is later) to two weeks after the last cutoff.
	start := now
	if start.After(cutWindows.AddDate(0, -1, 0)) {
		start = cutWindows.AddDate(0, -1, 0)
	}
	end := cutChrome.AddDate(0, 0, 60)
	const x0, x1 = 24.0, 676.0
	pos := func(t time.Time) float64 {
		f := float64(t.Sub(start)) / float64(end.Sub(start))
		return x0 + f*(x1-x0)
	}
	tx := pos(now)
	if tx > x1 {
		tx = x1
	}
	tl := timeline{TodayX: tx, WinX: pos(cutWindows), WebX: pos(cutChrome),
		WinClass: firstOf(statusClass(win), "info"), WebClass: firstOf(statusClass(web), "info"),
		Today: now.Format("2 Jan")}
	for m := time.Date(start.Year(), start.Month()+1, 1, 0, 0, 0, 0, time.UTC); m.Before(end); m = m.AddDate(0, 1, 0) {
		x := pos(m)
		if math.Abs(x-tl.WinX) < 22 || math.Abs(x-tl.WebX) < 22 {
			continue // the cutoff's own label is there
		}
		tl.Ticks = append(tl.Ticks, tick{x, m.Format("Jan")})
	}
	return tl
}

func daysUntil(now time.Time, t time.Time) int {
	d := int(t.Sub(now).Hours() / 24)
	if d < 0 {
		return 0
	}
	return d + 1
}

// richText escapes s and shows `backticked` parts as code.
func richText(s string) template.HTML {
	parts := strings.Split(template.HTMLEscapeString(s), "`")
	var b strings.Builder
	for i, p := range parts {
		switch {
		case i%2 == 1 && i < len(parts)-1:
			b.WriteString("<code>" + p + "</code>")
		case i%2 == 1:
			b.WriteString("`" + p)
		default:
			b.WriteString(p)
		}
	}
	return template.HTML(b.String())
}

// reportFindings leaves out notes the report already shows as tables.
func reportFindings(results []*Result, domains []*DomainReport) []reportFinding {
	var out []reportFinding
	for _, f := range collectFindings(results, domains) {
		if f.Severity == "info" && f.Area == "HTTPS" && strings.HasPrefix(f.Title, "Key exchange groups accepted") {
			continue
		}
		out = append(out, f)
	}
	return out
}

var reportTmpl = template.Must(template.New("r").Funcs(template.FuncMap{
	"word": func(s string) string { return firstOf(statusWord[s], s) },
	"cls":  statusClass,
	"rich": richText,
	"pq":   pqLabel,
	"inc":  func(i int) int { return i + 1 },
	"last": func(i, n int) bool { return i == n-1 },
}).Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}} · PostCurve report</title>
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Instrument+Serif:ital@0;1&family=Geist:wght@400;500;600&family=Geist+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>
@page{margin:0.5in 0.55in}
:root{--ink:#1c1c1a;--ink2:#4e4c46;--ink3:#77756d;--rule:#e4e2db;--soft:#f6f5f1;--band:#1c1c1a;--bone:#e7e5de;--orchid:#d9a7f0;--accent:#7e3ba8;--fail:#b3261e;--warn:#8a5a00;--pass:#1f6b45;--serif:"Instrument Serif",Georgia,serif;--sans:"Geist","Segoe UI",Helvetica,Arial,sans-serif;--mono:"Geist Mono",ui-monospace,Menlo,Consolas,monospace}
*{box-sizing:border-box}
html{-webkit-print-color-adjust:exact;print-color-adjust:exact}
body{margin:0;background:#fff;color:var(--ink);font:13.5px/1.55 var(--sans)}
main{max-width:860px;margin:0 auto;padding:0 0 32px}
.band{background:var(--band);color:var(--bone);padding:22px 28px;border-radius:0 0 14px 14px;display:flex;justify-content:space-between;align-items:center}
.mark{display:flex;align-items:center;gap:12px}
.mark svg{width:38px;height:38px}
.word{font:400 30px/1 var(--serif);letter-spacing:-0.01em}
.band .doc{text-align:right;font-size:11.5px;color:#b0aea6;line-height:1.5}
.band .doc b{color:var(--orchid);font-weight:500}
.wrap{padding:0 28px}
.eyebrow{margin:30px 0 4px;color:var(--ink3);font-size:12px}
h1{font:400 46px/1.02 var(--serif);letter-spacing:-0.015em;margin:0 0 8px;overflow-wrap:anywhere}
.verdict{font:italic 400 24px/1.25 var(--serif);margin:0 0 4px}
.verdict.fail{color:var(--fail)}.verdict.warn{color:var(--warn)}.verdict.pass{color:var(--pass)}
.summary{color:var(--ink2);margin:0 0 22px;max-width:60ch}
h2{font:400 25px/1.15 var(--serif);margin:34px 0 12px;break-after:avoid}
h2 small{font:500 11.5px var(--sans);color:var(--ink3);margin-left:8px;letter-spacing:0}
.grid{display:grid;grid-template-columns:repeat(4,1fr);border:1px solid var(--rule);border-radius:12px;overflow:hidden;break-inside:avoid}
.cell{padding:14px 16px;border-right:1px solid var(--rule)}
.cell:last-child{border-right:0}
.cell .n{font:400 34px/1 var(--serif);display:block;margin-bottom:6px}
.cell .l{font-size:11.5px;color:var(--ink3);line-height:1.4;display:block}
.cell.fail .n{color:var(--fail)}.cell.warn .n{color:var(--warn)}.cell.pass .n{color:var(--pass)}
.timeline{margin:18px 0 4px;break-inside:avoid}
.timeline svg{width:100%;height:auto;display:block}
.tl-label{font:500 11px var(--sans);fill:var(--ink2)}
.tl-date{font:400 16px var(--serif);fill:var(--ink)}
.tl-tick{font:10.5px var(--sans);fill:var(--ink3)}
.fail-f{fill:var(--fail)}.warn-f{fill:#c98a00}.pass-f{fill:var(--pass)}.info-f{fill:var(--ink3)}
.chain{list-style:none;margin:0;padding:0;break-inside:avoid}
.chain li{position:relative;padding:0 0 16px 30px}
.chain li::before{content:"";position:absolute;left:7px;top:8px;width:10px;height:10px;border-radius:50%;background:#fff;border:2px solid var(--ink)}
.chain li.bad::before{border-color:var(--fail);background:var(--fail)}
.chain li:not(:last-child)::after{content:"";position:absolute;left:12px;top:22px;bottom:0;border-left:1.5px solid var(--rule)}
.chain .role{font-size:11px;color:var(--ink3);display:block}
.chain .name{font-weight:500}
.chain .key{font:12px var(--mono);color:var(--ink2);margin-left:8px}
.chain .flag{display:block;color:var(--fail);font-size:12px}
.chain li.mine .flag{color:var(--warn)}
dl.kv{display:grid;grid-template-columns:15rem 1fr;margin:0;border-top:1px solid var(--rule)}
dl.kv dt,dl.kv dd{margin:0;padding:8px 0;border-bottom:1px solid var(--rule)}
dl.kv dt{color:var(--ink3)}
dl.kv dd{font:12.5px var(--mono);overflow-wrap:anywhere}
table{width:100%;border-collapse:collapse;font-size:12.5px}
th,td{text-align:left;padding:8px 6px;border-bottom:1px solid var(--rule);vertical-align:top}
th{font-weight:500;color:var(--ink3);font-size:11.5px}
tr{break-inside:avoid}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:7px;background:var(--ink3);vertical-align:1px}
.dot.fail{background:var(--fail)}.dot.warn{background:#c98a00}.dot.pass{background:var(--pass)}
.st{white-space:nowrap;font-weight:500}
.st.fail{color:var(--fail)}.st.warn{color:var(--warn)}.st.pass{color:var(--pass)}.st.info,.st.error,.st.skipped{color:var(--ink3)}
ol.findings{list-style:none;margin:0;padding:0;counter-reset:f}
ol.findings>li{counter-increment:f;display:grid;grid-template-columns:34px 1fr;gap:0 10px;padding:14px 0;border-top:1px solid var(--rule);break-inside:avoid}
ol.findings>li::before{content:counter(f);font:400 24px/1 var(--serif);color:var(--ink3)}
.pill{display:inline-block;font:500 10.5px var(--sans);letter-spacing:.02em;padding:2px 8px;border-radius:999px;margin-right:8px;vertical-align:2px;border:1px solid currentColor}
.pill.fail{color:var(--fail)}.pill.warn{color:var(--warn)}.pill.info{color:var(--ink3)}
.ftitle{font-weight:600}
.where{color:var(--ink3);font-size:11.5px;margin:2px 0 4px}
ul.fix{margin:8px 0 0;padding:0;list-style:none}
ul.fix li{padding:6px 10px;margin:0 0 6px;background:var(--soft);border-radius:8px;border-left:3px solid var(--accent);font-size:12.5px}
code{font:11.5px var(--mono);background:#fff;border:1px solid var(--rule);border-radius:4px;padding:0 4px;overflow-wrap:anywhere}
.fp{font:10.5px/1.5 var(--mono);color:var(--ink2);overflow-wrap:anywhere}
.method{color:var(--ink2);max-width:72ch}
.closing{break-inside:avoid}
footer{margin:30px 0 0;padding-top:12px;border-top:1px solid var(--rule);display:flex;justify-content:space-between;gap:16px;color:var(--ink3);font-size:11px}
footer a{color:var(--accent)}
a{color:var(--accent)}
.pb{break-before:page}
.summary-t{margin-bottom:8px}
.host.pb .eyebrow{margin-top:0}
@media screen{.host.pb{margin-top:56px;padding-top:8px;border-top:1px solid var(--rule)}}
</style></head><body><main>
<div class="band">
  <div class="mark">
    <svg viewBox="0 0 40 40" aria-hidden="true">
      <path d="M4 30 C 10 30, 12 8, 20 8 S 30 30, 36 30" fill="none" stroke="#e7e5de" stroke-width="1.6" stroke-linecap="round"/>
      <g fill="#d9a7f0"><circle cx="20" cy="8" r="2.2"/><circle cx="12" cy="20" r="1.6"/><circle cx="28" cy="20" r="1.6"/><circle cx="4" cy="30" r="1.6"/><circle cx="36" cy="30" r="1.6"/><circle cx="20" cy="30" r="1.6"/></g>
      <path d="M12 20 L20 30 L28 20 M4 30 L12 20 M28 20 L36 30" fill="none" stroke="#d9a7f0" stroke-width="0.9" opacity=".75"/>
    </svg>
    <span class="word">PostCurve</span>
  </div>
  <div class="doc"><b>Readiness report</b><br>{{.When}}</div>
</div>

<div class="wrap">
{{if gt .Count 1}}<h1 style="margin-top:30px">{{.Count}} sites</h1>
<div class="grid" style="margin:14px 0 22px">
  <div class="cell"><span class="n">{{$.DaysWin}}</span><span class="l">days until Windows drops P-256 roots (23 February 2027)</span></div>
  <div class="cell"><span class="n">{{$.DaysWeb}}</span><span class="l">days until Chrome and Edge drop P-256 CAs (15 March 2027)</span></div>
  <div class="cell {{if .Tally.Fail}}fail{{else}}pass{{end}}"><span class="n">{{.Tally.Fail}}</span><span class="l">need action now</span></div>
  <div class="cell"><span class="n">{{.Tally.PQ}}<span style="color:var(--ink3)">/{{.Tally.Checked}}</span></span><span class="l">have post-quantum key exchange on</span></div>
</div>
<table class="summary-t"><tr><th>Site</th><th>Verdict</th><th>Windows</th><th>Chrome and Edge</th><th>Post-quantum</th></tr>
{{range .Hosts}}<tr><td>{{.R.Host}}</td><td class="st {{.R.Verdict}}">{{.Verdict}}</td><td class="st {{cls .Win}}">{{or (word .Win) "–"}}</td><td class="st {{cls .Web}}">{{or (word .Web) "–"}}</td><td>{{or .PQ "–"}}</td></tr>{{end}}</table>{{end}}

{{range .Hosts}}
<section class="host{{if and (gt $.Count 1) (ne .R.Verdict "error")}} pb{{end}}">
<p class="eyebrow">{{if eq $.Count 1}}Checked site{{else}}Site{{end}}</p>
<h1>{{.R.Host}}</h1>
<p class="verdict {{.R.Verdict}}">{{.Verdict}}.</p>
<p class="summary">{{.R.Summary}}{{if .R.Error}} {{.R.Error}}{{end}}</p>
{{if ne .R.Verdict "error"}}
<div class="grid">
  <div class="cell {{cls .Win}}"><span class="n">{{$.DaysWin}}</span><span class="l">days until Windows drops P-256 roots. This site: <b>{{word .Win}}</b></span></div>
  <div class="cell {{cls .Web}}"><span class="n">{{$.DaysWeb}}</span><span class="l">days until Chrome and Edge drop P-256 CAs. This site: <b>{{word .Web}}</b></span></div>
  <div class="cell {{.PQClass}}"><span class="n">{{.PQ}}</span><span class="l">post-quantum key exchange (X25519MLKEM768)</span></div>
  <div class="cell {{if .Fails}}fail{{else if .Warns}}warn{{else}}pass{{end}}"><span class="n">{{.Fails}}<span style="color:var(--ink3)"> · </span>{{.Warns}}</span><span class="l">to fix now · upgrades worth making</span></div>
</div>
<div class="timeline"><svg viewBox="0 0 700 96" role="img" aria-label="Timeline of the 2027 cutoffs">
  <line x1="24" y1="56" x2="676" y2="56" stroke="#e4e2db" stroke-width="2"/>
  {{range .Timeline.Ticks}}<line x1="{{.X}}" y1="51" x2="{{.X}}" y2="61" stroke="#cfccc3" stroke-width="1"/><text x="{{.X}}" y="44" text-anchor="middle" class="tl-tick">{{.Label}}</text>{{end}}
  <line x1="{{.Timeline.TodayX}}" y1="56" x2="{{.Timeline.WebX}}" y2="56" stroke="#1c1c1a" stroke-width="2" stroke-dasharray="1 4" stroke-linecap="round"/>
  <circle cx="{{.Timeline.TodayX}}" cy="56" r="5" fill="#1c1c1a"/>
  <text x="{{.Timeline.TodayX}}" dx="-4" y="84" text-anchor="start" class="tl-label">Today, {{.Timeline.Today}}</text>
  <line x1="{{.Timeline.WinX}}" y1="20" x2="{{.Timeline.WinX}}" y2="48" stroke="#cfccc3"/>
  <circle cx="{{.Timeline.WinX}}" cy="56" r="8" class="{{.Timeline.WinClass}}-f"/>
  <text x="{{.Timeline.WinX}}" dx="-6" y="16" text-anchor="end" class="tl-date">23 February</text>
  <text x="{{.Timeline.WinX}}" dx="6" y="84" text-anchor="end" class="tl-label">Windows · {{word .Win}}</text>
  <line x1="{{.Timeline.WebX}}" y1="20" x2="{{.Timeline.WebX}}" y2="48" stroke="#cfccc3"/>
  <circle cx="{{.Timeline.WebX}}" cy="56" r="8" class="{{.Timeline.WebClass}}-f"/>
  <text x="{{.Timeline.WebX}}" dx="6" y="16" text-anchor="start" class="tl-date">15 March</text>
  <text x="{{.Timeline.WebX}}" dx="-6" y="84" text-anchor="start" class="tl-label">Chrome and Edge · {{word .Web}}</text>
</svg></div>

<h2>Chain of trust <small>from this site to the root browsers trust</small></h2>
<ol class="chain">{{range $i, $c := .Chain}}<li class="{{if .Bad}}bad{{else if .Flag}}mine{{end}}"><span class="role">{{.Role}}</span><span class="name">{{.Subject}}</span><span class="key">{{.Key}}</span>{{if .Flag}}<span class="flag">{{.Flag}}</span>{{end}}</li>{{end}}</ol>

<h2>Connection <small>what the server accepts</small></h2>
<dl class="kv">{{range .Conn}}<dt>{{index . 0}}</dt><dd>{{index . 1}}</dd>{{end}}</dl>

{{with .Ledger}}<h2>Beyond HTTPS <small>DNS, mail, signing keys, SSH, other ports, VPN</small></h2>
<table><tr><th style="width:38%">Area</th><th style="width:16%">Status</th><th>Summary</th></tr>
{{range .}}<tr><td><span class="dot {{.Status}}"></span>{{.Title}}</td><td class="st {{.Status}}">{{word .Status}}</td><td>{{.Summary}}</td></tr>{{end}}</table>{{end}}
{{end}}
</section>
{{end}}

<h2>What to do <small>in order of priority</small></h2>
{{if not .Findings}}<p>Nothing to fix.</p>{{end}}
<ol class="findings">{{range .Findings}}<li><div><span class="pill {{.Severity}}">{{.Priority}}</span><span class="ftitle">{{.Title}}</span>
<p class="where">{{.Host}} · {{.Area}}</p>{{.Detail}}{{if ne .Severity "info"}}{{with .Fix}}<ul class="fix">{{range .}}<li>{{rich .}}</li>{{end}}</ul>{{end}}{{end}}</div></li>{{end}}</ol>

{{range .Hosts}}{{if .Certs}}<h2>Certificates <small>{{.R.Host}}, SHA-256 fingerprints</small></h2>
<table><tr><th style="width:38%">Certificate</th><th style="width:16%">Expires</th><th>Fingerprint</th></tr>
{{range .Certs}}<tr><td>{{.Subject}}</td><td>{{.Expires}}</td><td class="fp">{{.SHA256}}</td></tr>{{end}}</table>{{end}}{{end}}

<div class="closing"><h2>Method and limits</h2>
<p class="method">PostCurve connects the way a browser would, builds the trust path to public root certificates (including roots the server doesn't send), and offers the same key shares Chrome does. Beyond HTTPS, it reads public DNS records and sends only the first messages any client would to mail, SSH, other TLS and VPN services; it never logs in. Results are a point-in-time view from one network: CDNs, load balancers and firewalls can answer differently elsewhere. “Ready” means ready for the announced 2027 changes, not a compliance certification.</p>
<footer><span>Generated by PostCurve · <a href="{{.Site}}">{{.SiteName}}</a></span><span>Free and open source under the Apache License 2.0</span></footer></div>
</div>
</main>{{if .AutoPrint}}<script>{{.Script}}</script>{{end}}</body></html>`))

// reportScript opens the print dialog once fonts have loaded.
const reportScript = `addEventListener("load",function(){(document.fonts?document.fonts.ready:Promise.resolve()).then(function(){setTimeout(print,250)})})`

// ReportScriptHash is the CSP hash of the report's only script.
var ReportScriptHash = func() string {
	h := sha256.Sum256([]byte(reportScript))
	return base64.StdEncoding.EncodeToString(h[:])
}()

// ReportOptions changes how the HTML report renders.
type ReportOptions struct {
	AutoPrint bool // open the print dialog when the page loads (for the website's PDF button)
}

// ReportHTML renders a printable report.
func ReportHTML(results []*Result, domains []*DomainReport, site string) (string, error) {
	return ReportHTMLWith(results, domains, site, ReportOptions{})
}

// ReportHTMLWith renders a printable report with options.
func ReportHTMLWith(results []*Result, domains []*DomainReport, site string, opt ReportOptions) (string, error) {
	now := time.Now().UTC()
	var hosts []hostView
	for _, r := range results {
		if r != nil {
			hosts = append(hosts, buildView(r, domains, now))
		}
	}
	title := "Readiness report"
	if len(hosts) == 1 {
		title = hosts[0].R.Host
	} else if len(hosts) > 1 {
		title = fmt.Sprintf("%d sites", len(hosts))
	}
	var tally struct{ Fail, PQ, Checked int }
	for _, h := range hosts {
		if h.R.Verdict == "error" {
			continue
		}
		tally.Checked++
		if h.R.Verdict == "fail" {
			tally.Fail++
		}
		if h.PQ == "On" {
			tally.PQ++
		}
	}
	var b strings.Builder
	err := reportTmpl.Execute(&b, map[string]any{
		"Title": title, "When": now.Format("2 January 2006, 15:04 UTC"), "Site": site,
		"SiteName": strings.TrimPrefix(strings.TrimPrefix(site, "https://"), "http://"),
		"Hosts":    hosts, "Count": len(hosts), "Findings": reportFindings(results, domains),
		"DaysWin": daysUntil(now, cutWindows), "DaysWeb": daysUntil(now, cutChrome), "AutoPrint": opt.AutoPrint, "Script": template.JS(reportScript), "Tally": tally,
	})
	return b.String(), err
}
