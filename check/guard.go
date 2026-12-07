package check

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"strings"
)

var labelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// NormalizeHost turns "https://Example.com:443/path" into "example.com".
func NormalizeHost(in string) (string, error) {
	s := strings.TrimSpace(strings.ToLower(in))
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if h, p, err := net.SplitHostPort(s); err == nil {
		if p != "443" {
			return "", errors.New("only port 443 is checked")
		}
		s = h
	}
	s = strings.TrimSuffix(s, ".")
	if len(s) == 0 || len(s) > 253 {
		return "", errors.New("enter a domain name like example.com")
	}
	if net.ParseIP(strings.Trim(s, "[]")) != nil {
		return "", errors.New("enter a domain name, not an IP address")
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return "", errors.New("enter a full domain name like example.com")
	}
	for _, l := range labels {
		if !labelRe.MatchString(l) {
			// allow punycode/IDN already converted; reject anything else
			return "", errors.New("that doesn't look like a valid domain name")
		}
	}
	return s, nil
}

// Guard stops the checker from being pointed at private networks.
type Guard struct {
	AllowPrivate bool
	Resolver     *net.Resolver
	Static       map[string]net.IP // tests only
}

var blocked = func() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
		"::/128", "::1/128", "::ffff:0:0/96", "64:ff9b::/96", "100::/64", "2001:db8::/32",
		"fc00::/7", "fe80::/10", "ff00::/8", "fdaa::/16",
	} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}()

func isPublic(ip net.IP) bool {
	a, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	a = a.Unmap()
	for _, p := range blocked {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// Resolve returns one public address for host, preferring IPv4.
// If any answer is private, the host is refused outright (DNS-rebinding guard).
func (g *Guard) Resolve(ctx context.Context, host string) (net.IP, error) {
	if ip, ok := g.Static[host]; ok { // tests only
		return ip, nil
	}
	addrs, err := g.Resolver.LookupIPAddr(ctx, host)
	if err != nil || len(addrs) == 0 {
		return nil, errors.New("that domain doesn't resolve — check the spelling")
	}
	var v4, v6 net.IP
	for _, a := range addrs {
		if !g.AllowPrivate && !isPublic(a.IP) {
			return nil, errors.New("that domain points to a private or reserved address, which we don't check")
		}
		if a.IP.To4() != nil && v4 == nil {
			v4 = a.IP
		} else if v6 == nil {
			v6 = a.IP
		}
	}
	if v4 != nil {
		return v4, nil
	}
	return v6, nil
}
