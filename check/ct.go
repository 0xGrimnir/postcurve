package check

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// CTSource is the Certificate Transparency search endpoint (crt.sh's JSON
// output). Overridable for tests and self-hosted mirrors.
var CTSource = "https://crt.sh/"

// Discovery lists hostnames found in Certificate Transparency logs.
type Discovery struct {
	Domain    string   `json:"domain"`
	Names     []string `json:"names"`
	Total     int      `json:"total"`
	Truncated bool     `json:"truncated"`
}

// Discover finds every hostname under domain that has appeared on a publicly
// logged certificate. Wildcards are reported without the "*." prefix.
func Discover(ctx context.Context, domain string, limit int) (*Discovery, error) {
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	u := CTSource + "?q=" + url.QueryEscape("%."+domain) + "&output=json&exclude=expired"
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", u, nil)
	req.Header.Set("User-Agent", "PostCurve/1.0 (+https://postcurve.dev)")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, errors.New("the Certificate Transparency search didn't answer in time — try again in a minute")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("the Certificate Transparency search returned HTTP %d — try again in a minute", resp.StatusCode)
	}
	var rows []struct {
		NameValue string `json:"name_value"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&rows); err != nil {
		return nil, errors.New("couldn't read the Certificate Transparency results")
	}
	seen := map[string]bool{}
	for _, r := range rows {
		for _, n := range strings.Split(r.NameValue, "\n") {
			n = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(n)), "*.")
			if n == "" || strings.ContainsAny(n, " @*") {
				continue
			}
			if n == domain || strings.HasSuffix(n, "."+domain) {
				seen[n] = true
			}
		}
	}
	d := &Discovery{Domain: domain}
	for n := range seen {
		d.Names = append(d.Names, n)
	}
	sort.Slice(d.Names, func(i, j int) bool {
		a, b := d.Names[i], d.Names[j]
		if strings.Count(a, ".") != strings.Count(b, ".") {
			return strings.Count(a, ".") < strings.Count(b, ".")
		}
		return a < b
	})
	d.Total = len(d.Names)
	if limit > 0 && len(d.Names) > limit {
		d.Names, d.Truncated = d.Names[:limit], true
	}
	return d, nil
}
