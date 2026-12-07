package check

import (
	"fmt"
	"html/template"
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

var reportTmpl = template.Must(template.New("r").Funcs(template.FuncMap{"pq": pqLabel, "pct": pct}).Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{.Title}}</title>
<style>
:root{--ink:#1c1c1a;--ink2:#55544f;--rule:#d9d7cf;--fail:#b3261e;--warn:#8a5a00;--pass:#1f6b45;--accent:#7a3e9d}
body{margin:0;background:#fff;color:var(--ink);font:15px/1.55 -apple-system,"Segoe UI",Helvetica,Arial,sans-serif}
main{max-width:860px;margin:0 auto;padding:40px 24px}
h1{font:400 34px/1.1 Georgia,serif;margin:0 0 6px}h2{font:400 22px/1.2 Georgia,serif;margin:36px 0 12px;border-bottom:1px solid var(--rule);padding-bottom:6px}
.meta{color:var(--ink2);margin:0 0 24px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.tile{border:1px solid var(--rule);border-radius:8px;padding:14px}.tile b{display:block;font:400 30px Georgia,serif}.tile span{color:var(--ink2);font-size:13px}
.tile.fail b{color:var(--fail)}.tile.pass b{color:var(--pass)}.tile.warn b{color:var(--warn)}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;padding:8px 6px;border-bottom:1px solid var(--rule);vertical-align:top}th{color:var(--ink2);font-weight:600}
.sev{font-weight:600;white-space:nowrap}.sev.fail{color:var(--fail)}.sev.warn{color:var(--warn)}.sev.info{color:var(--ink2)}
ul.fix{margin:6px 0 0;padding-left:18px;color:var(--ink2)}code{font:13px ui-monospace,Menlo,monospace}
footer{margin-top:40px;color:var(--ink2);font-size:13px}a{color:var(--accent)}
</style></head><body><main>
<h1>{{.Title}}</h1>
<p class="meta">Checked {{.When}}. Generated by <a href="{{.Site}}">PostCurve</a>.</p>
<h2>Executive summary</h2>
<div class="tiles">
<div class="tile {{if .S.Blocked}}fail{{else}}pass{{end}}"><b>{{.S.Blocked}}</b><span>will be distrusted by Windows, Chrome or Edge in 2027</span></div>
<div class="tile pass"><b>{{pct .S.PQDefault .OK}}</b><span>post-quantum key exchange by default ({{.S.PQDefault}} of {{.OK}})</span></div>
<div class="tile warn"><b>{{.S.PQAvailable}}</b><span>post-quantum available, not chosen by default</span></div>
<div class="tile"><b>{{.S.Classical}}</b><span>classical key exchange only</span></div>
{{if .S.Errors}}<div class="tile"><b>{{.S.Errors}}</b><span>couldn't be checked</span></div>{{end}}
</div>
<h2>Deadlines</h2>
<table><tr><th>Change</th><th>Date</th><th>Rule</th></tr>
<tr><td>Windows</td><td>23 February 2027</td><td>Stops trusting ECDSA P-256 root certificates</td></tr>
<tr><td>Microsoft Edge and WebView2</td><td>15 March 2027</td><td>Stops trusting any CA certificate with a P-256 key</td></tr>
<tr><td>Google Chrome</td><td>15 March 2027</td><td>Stops trusting any CA certificate with a P-256 key</td></tr></table>
<h2>Sites</h2>
<table><tr><th>Site</th><th>Verdict</th><th>P-256 CA</th><th>Post-quantum</th><th>Site key</th></tr>
{{range .Results}}{{if .}}<tr><td>{{.Host}}</td><td class="sev {{.Verdict}}">{{.Verdict}}</td><td>{{.P256CA}}</td><td>{{pq .}}</td><td>{{with .Served}}{{(index . 0).KeyType}}{{end}}</td></tr>{{end}}{{end}}
</table>
<h2>Findings by priority</h2>
{{if not .Findings}}<p>Nothing to fix.</p>{{end}}
<table>{{range .Findings}}<tr><td class="sev {{.Severity}}">{{.Priority}}</td><td><b>{{.Title}}</b><br><span style="color:var(--ink2)">{{.Host}} · {{.Area}}</span><br>{{.Detail}}{{if ne .Severity "info"}}{{with .Fix}}<ul class="fix">{{range .}}<li>{{.}}</li>{{end}}</ul>{{end}}{{end}}</td></tr>{{end}}</table>
<h2>Method and limits</h2>
<p>PostCurve connects the way a browser would, builds the trust path to public roots, and offers the same key shares Chrome does. Results are a point-in-time view from one network; CDNs and load balancers can answer differently elsewhere. “Ready” means ready for the announced 2027 changes, not a compliance certification.</p>
<footer>PostCurve is free and open source (Apache 2.0). {{.Site}}</footer>
</main></body></html>`))

// ReportHTML renders a printable report.
func ReportHTML(results []*Result, domains []*DomainReport, site string) (string, error) {
	s := SummarizeResults(results)
	title := "PostCurve report"
	if len(results) == 1 && results[0] != nil {
		title += ": " + results[0].Host
	}
	var b strings.Builder
	err := reportTmpl.Execute(&b, map[string]any{
		"Title": title, "When": time.Now().UTC().Format("2 January 2006, 15:04 MST"), "Site": site,
		"S": s, "OK": s.Endpoints - s.Errors, "Results": results, "Findings": collectFindings(results, domains),
	})
	return b.String(), err
}
