package main

import (
	"net/http/httptest"
	"testing"
)

func TestClientIP(t *testing.T) {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "203.0.113.9:5000"
	r.Header.Set("Fly-Client-IP", "198.51.100.7")
	r.Header.Set("CF-Connecting-IP", "192.0.2.1")

	trustedIPHeader = ""
	if got := clientIP(r); got != "203.0.113.9" {
		t.Errorf("untrusted headers were used: %s", got)
	}
	trustedIPHeader = "Fly-Client-IP"
	if got := clientIP(r); got != "198.51.100.7" {
		t.Errorf("trusted header ignored: %s", got)
	}
	r.Header.Set("Fly-Client-IP", "not an ip")
	if got := clientIP(r); got != "203.0.113.9" {
		t.Errorf("junk header should fall back to the peer: %s", got)
	}
	r.Header.Set("Fly-Client-IP", "2001:db8:1:2:aaaa::1")
	a := clientIP(r)
	r.Header.Set("Fly-Client-IP", "2001:db8:1:2:bbbb::9")
	if b := clientIP(r); a != b || a != "2001:db8:1:2::/64" {
		t.Errorf("IPv6 should group by /64: %s vs %s", a, b)
	}
	trustedIPHeader = ""
}
