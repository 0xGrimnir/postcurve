package check

import (
	"context"
	"sort"
	"strings"
)

const (
	typeTXT = 16
	typeCAA = 257
)

// CAADetails lists the certificate authorities a domain allows.
type CAADetails struct {
	Name      string   `json:"name,omitempty"` // where the records were found
	Issue     []string `json:"issue,omitempty"`
	IssueWild []string `json:"issueWild,omitempty"`
	IODEF     []string `json:"iodef,omitempty"`
}

func parseCAA(data []byte) (tag, value string, ok bool) {
	if len(data) < 2 {
		return "", "", false
	}
	tl := int(data[1])
	if len(data) < 2+tl {
		return "", "", false
	}
	return strings.ToLower(string(data[2 : 2+tl])), string(data[2+tl:]), true
}

// CheckCAA reads CAA records the way a CA does: at the host, then each parent
// up to the zone apex, stopping at the first name that has any.
func (ck *Checker) CheckCAA(ctx context.Context, host, zone string) Section {
	s := Section{ID: "caa", Title: "Certificate authority rules (CAA)", Findings: []Finding{}}
	d := CAADetails{}
	labels := strings.Split(host, ".")
	for i := 0; i < len(labels)-1; i++ {
		name := strings.Join(labels[i:], ".")
		recs, rcode, err := queryDNS(ctx, ck.DNS, name, typeCAA)
		if err != nil || (rcode != 0 && rcode != 3) {
			s.Status, s.Summary = "error", "We couldn't query CAA records."
			return s
		}
		if len(recs) > 0 {
			d.Name = name
			for _, r := range recs {
				tag, val, ok := parseCAA(r.Data)
				if !ok {
					continue
				}
				v := strings.TrimSpace(strings.SplitN(val, ";", 2)[0])
				if v == "" {
					v = "(nobody)"
				}
				switch tag {
				case "issue":
					d.Issue = append(d.Issue, v)
				case "issuewild":
					d.IssueWild = append(d.IssueWild, v)
				case "iodef":
					d.IODEF = append(d.IODEF, val)
				}
			}
			break
		}
		if name == zone {
			break
		}
	}
	sort.Strings(d.Issue)
	sort.Strings(d.IssueWild)
	s.Details = d
	if d.Name == "" {
		s.Status, s.Summary = "info", "Any CA may issue certificates."
		s.Findings = append(s.Findings, Finding{ID: "caa-none", Severity: "info",
			Title:  "No CAA records",
			Detail: "Any publicly trusted CA may issue certificates for this name. Publishing CAA records limits that to the CAs you use, which makes mis-issuance harder."})
		return s
	}
	list := strings.Join(d.Issue, ", ")
	if list == "" {
		list = "none listed for ordinary certificates"
	}
	f := Finding{ID: "caa", Severity: "info", Title: "CAA allows: " + list,
		Detail: "Found at " + d.Name + ". If you move to a new CA to get off a P-256 chain, add that CA here first or it won't be able to issue."}
	if len(d.IssueWild) > 0 {
		f.Detail += " Wildcard certificates: " + strings.Join(d.IssueWild, ", ") + "."
	}
	s.Findings = append(s.Findings, f)
	s.Status, s.Summary = "info", "Allowed CAs: "+list+"."
	return s
}
