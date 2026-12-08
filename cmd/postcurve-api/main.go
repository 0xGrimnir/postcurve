// Command postcurve-api serves the PostCurve checker over HTTP.
package main

import (
	"context"
	"crypto/subtle"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"html/template"
	"log"
	"net"
	"net/http"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/0xGrimnir/postcurve/check"
)

const maxBulk = 25

type limiter struct {
	rate, burst float64 // tokens per minute, bucket size
	mu          sync.Mutex
	b           map[string]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

func newLimiter(perMin, burst float64) *limiter {
	return &limiter{rate: perMin, burst: burst, b: map[string]*bucket{}}
}

func (l *limiter) allow(key string, cost float64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	b := l.b[key]
	if b == nil {
		if len(l.b) > 50000 {
			l.b = map[string]*bucket{}
		}
		b = &bucket{tokens: l.burst, last: now}
		l.b[key] = b
	}
	b.tokens += now.Sub(b.last).Minutes() * l.rate
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	b.last = now
	if b.tokens < cost {
		return false
	}
	b.tokens -= cost
	return true
}

type cache[T any] struct {
	mu  sync.Mutex
	ttl time.Duration
	m   map[string]cacheItem[T]
}

type cacheItem[T any] struct {
	at time.Time
	v  T
}

func newCache[T any](ttl time.Duration) *cache[T] {
	return &cache[T]{ttl: ttl, m: map[string]cacheItem[T]{}}
}

func (c *cache[T]) get(k string) (T, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	it, ok := c.m[k]
	if !ok || time.Since(it.at) > c.ttl {
		var zero T
		return zero, false
	}
	return it.v, true
}

func (c *cache[T]) put(k string, v T) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) > 20000 {
		c.m = map[string]cacheItem[T]{}
	}
	c.m[k] = cacheItem[T]{time.Now(), v}
}

type server struct {
	ck      *check.Checker
	origins map[string]bool
	dataDir string
	admin   string
	sem     chan struct{}
	heavy   chan struct{} // domain checks: each one fans out to dozens of connections
	ctSem   chan struct{} // Certificate Transparency searches: large downloads
	saveMu  sync.Mutex

	limCheck, limDomain, limBulk, limDiscover, limBadge, limForm, limKeys *limiter
	signer                                                                *check.Signer
	site                                                                  string // the website, linked from reports

	checks    *cache[*check.Result]
	domains   *cache[*check.DomainReport]
	discovers *cache[*check.Discovery]
}

func env(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func main() {
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if extra := os.Getenv("EXTRA_ROOTS"); extra != "" { // testing only
		if pem, err := os.ReadFile(extra); err == nil {
			roots.AppendCertsFromPEM(pem)
		}
	}
	ck := check.New(roots, &check.Guard{AllowPrivate: os.Getenv("ALLOW_PRIVATE") == "1", Resolver: net.DefaultResolver})
	trustedIPHeader = os.Getenv("TRUST_PROXY_HEADER")
	ck.Port = env("CHECK_PORT", "443")
	ck.SMTPPort = env("SMTP_PORT", "25")
	if v := os.Getenv("CT_SOURCE"); v != "" {
		check.CTSource = v
	}
	if v := os.Getenv("GITHUB_URL"); v != "" { // GitHub Enterprise
		check.GitHubBase = strings.TrimSuffix(v, "/")
	}
	if v := os.Getenv("GITLAB_URL"); v != "" { // GitLab self-managed
		check.GitLabBase = strings.TrimSuffix(v, "/")
	}
	s := &server{
		ck:          ck,
		origins:     map[string]bool{},
		dataDir:     env("DATA_DIR", "./data"),
		site:        env("SITE_URL", "https://postcurve.dev"),
		admin:       os.Getenv("ADMIN_TOKEN"),
		sem:         make(chan struct{}, 32),
		heavy:       make(chan struct{}, 6),
		ctSem:       make(chan struct{}, 2),
		limCheck:    newLimiter(10, 6),
		limDomain:   newLimiter(6, 4),
		limBulk:     newLimiter(0.3, 2), // two bulk runs, then one every ~3 minutes
		limDiscover: newLimiter(3, 3),
		limBadge:    newLimiter(60, 30),
		limForm:     newLimiter(3, 3),
		limKeys:     newLimiter(6, 4),
		checks:      newCache[*check.Result](5 * time.Minute),
		domains:     newCache[*check.DomainReport](10 * time.Minute),
		discovers:   newCache[*check.Discovery](time.Hour),
	}
	for _, o := range strings.Split(env("ALLOWED_ORIGINS", "*"), ",") {
		s.origins[strings.TrimSpace(o)] = true
	}
	_ = os.MkdirAll(s.dataDir, 0o700)
	if sg, err := check.LoadOrCreateSigner(filepath.Join(s.dataDir, "signing.key"), env("API_ISSUER", "https://api.postcurve.dev")); err == nil {
		s.signer = sg
	} else {
		log.Printf("signing disabled: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	mux.HandleFunc("GET /api/check", s.handleCheck)
	mux.HandleFunc("GET /api/domain", s.handleDomain)
	mux.HandleFunc("POST /api/bulk", s.handleBulk)
	mux.HandleFunc("GET /api/discover", s.handleDiscover)
	mux.HandleFunc("GET /api/badge", s.handleBadge)
	mux.HandleFunc("POST /api/chain", s.handleChain)
	mux.HandleFunc("GET /api/keys", s.handleKeys)
	mux.HandleFunc("GET /api/fix", s.handleFix)
	mux.HandleFunc("GET /api/cbom", s.handleCBOM)
	mux.HandleFunc("GET /api/report", s.handleReport)
	mux.HandleFunc("GET /api/attest", s.handleAttest)
	mux.HandleFunc("GET /api/jwks", s.handleJWKS)
	mux.HandleFunc("GET /.well-known/jwks.json", s.handleJWKS)
	mux.HandleFunc("POST /api/interest", s.handleInterest)
	mux.HandleFunc("GET /api/admin/interest", s.handleExport)

	addr := ":" + env("PORT", "8080")
	log.Printf("listening on %s", addr)
	srv := &http.Server{Addr: addr, Handler: s.cors(mux), ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 120 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

func (s *server) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		o := r.Header.Get("Origin")
		if o != "" && (s.origins["*"] || s.origins[o]) {
			w.Header().Set("Access-Control-Allow-Origin", o)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// trustedIPHeader names a header that the proxy in front of the API sets and
// that clients can't forge (Fly-Client-IP on Fly). Empty means the API is
// reached directly, so only the connection's own address is trusted.
var trustedIPHeader = ""

// clientIP is what rate limits count against. A header is believed only when
// TRUST_PROXY_HEADER names it; otherwise anyone could pick their own address.
// IPv6 addresses are grouped by /64, since one user usually holds a whole /64.
func clientIP(r *http.Request) string {
	var ip net.IP
	if trustedIPHeader != "" {
		ip = net.ParseIP(strings.TrimSpace(r.Header.Get(trustedIPHeader)))
	}
	if ip == nil {
		h, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			h = r.RemoteAddr
		}
		ip = net.ParseIP(h)
	}
	if ip == nil {
		return r.RemoteAddr
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// streamer writes newline-delimited JSON events, for clients that ask with ?stream=1.
type streamer struct {
	w  http.ResponseWriter
	f  http.Flusher
	mu sync.Mutex
}

func newStreamer(w http.ResponseWriter) *streamer {
	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	f, _ := w.(http.Flusher)
	st := &streamer{w: w, f: f}
	st.send(map[string]string{"event": "start"})
	return st
}

func (st *streamer) send(v any) {
	st.mu.Lock()
	defer st.mu.Unlock()
	_ = json.NewEncoder(st.w).Encode(v)
	if st.f != nil {
		st.f.Flush()
	}
}

func (st *streamer) step(name, detail string) {
	st.send(map[string]string{"event": "step", "step": name, "detail": detail})
}

// writeOrStream reports an error as JSON, or as a stream event once streaming has started.
func writeOrStream(w http.ResponseWriter, st *streamer, code int, msg string) {
	if st != nil {
		st.send(map[string]string{"event": "error", "error": msg})
		return
	}
	writeJSON(w, code, map[string]string{"error": msg})
}

func tooMany(w http.ResponseWriter) {
	writeJSON(w, 429, map[string]string{"error": "Too many requests from your network. Give it a minute."})
}

// acquire waits for room in a limited pool, answering 503 if none frees up.
func acquire(w http.ResponseWriter, pool chan struct{}, wait time.Duration) (func(), bool) {
	select {
	case pool <- struct{}{}:
		return func() { <-pool }, true
	case <-time.After(wait):
		writeJSON(w, 503, map[string]string{"error": "We're busy right now. Try again in a moment."})
		return nil, false
	}
}

// slot waits for a worker slot so the server never runs too many checks at once.
func (s *server) slot(w http.ResponseWriter) (func(), bool) {
	select {
	case s.sem <- struct{}{}:
		return func() { <-s.sem }, true
	case <-time.After(15 * time.Second):
		writeJSON(w, 503, map[string]string{"error": "We're busy right now. Try again in a moment."})
		return nil, false
	}
}

func (s *server) httpsCheck(ctx context.Context, host string, fresh bool) *check.Result {
	if c, ok := s.checks.get(host); ok && !fresh {
		return c
	}
	return s.runCheck(ctx, host, nil)
}

// runCheck runs one HTTPS check, turning a panic into an error result and
// caching good results.
func (s *server) runCheck(ctx context.Context, host string, progress check.Progress) *check.Result {
	var res *check.Result
	if err := check.Safely("check of "+host, func() { res = s.ck.CheckProgress(ctx, host, progress) }); err != nil || res == nil {
		return &check.Result{Host: host, CheckedAt: time.Now().UTC(), Verdict: "error", Summary: "We couldn't check this host.", Error: "the check failed unexpectedly", Findings: []check.Finding{}}
	}
	if res.Verdict != "error" {
		s.checks.put(host, res)
	}
	return res
}

func (s *server) handleCheck(w http.ResponseWriter, r *http.Request) {
	host, err := check.NormalizeHost(r.URL.Query().Get("host"))
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	fresh := r.URL.Query().Get("fresh") == "1"
	stream := r.URL.Query().Get("stream") == "1"
	if c, ok := s.checks.get(host); ok && !fresh {
		if stream {
			newStreamer(w).send(map[string]any{"event": "result", "cached": true, "result": c})
			return
		}
		writeJSON(w, 200, c)
		return
	}
	if !s.limCheck.allow(clientIP(r), 1) {
		tooMany(w)
		return
	}
	done, ok := s.slot(w)
	if !ok {
		return
	}
	defer done()
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	var st *streamer
	var progress check.Progress
	if stream {
		st = newStreamer(w)
		progress = st.step
	}
	res := s.runCheck(ctx, host, progress)
	log.Printf("check host=%s verdict=%s p256ca=%s", host, res.Verdict, res.P256CA)
	if st != nil {
		st.send(map[string]any{"event": "result", "result": res})
		return
	}
	writeJSON(w, 200, res)
}

func (s *server) handleDomain(w http.ResponseWriter, r *http.Request) {
	host, err := check.NormalizeHost(r.URL.Query().Get("host"))
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	stream := r.URL.Query().Get("stream") == "1"
	if c, ok := s.domains.get(host); ok {
		if stream {
			newStreamer(w).send(map[string]any{"event": "result", "cached": true, "result": c})
			return
		}
		writeJSON(w, 200, c)
		return
	}
	if !s.limDomain.allow(clientIP(r), 1) {
		tooMany(w)
		return
	}
	done, ok := s.slot(w)
	if !ok {
		return
	}
	defer done()
	hdone, ok := acquire(w, s.heavy, 20*time.Second)
	if !ok {
		return
	}
	defer hdone()
	ctx, cancel := context.WithTimeout(r.Context(), 75*time.Second)
	defer cancel()
	var st *streamer
	var progress check.Progress
	if stream {
		st = newStreamer(w)
		progress = st.step
	}
	var rep *check.DomainReport
	if err := check.Safely("domain check of "+host, func() { rep = s.ck.CheckDomainProgress(ctx, host, check.AllDomainChecks, progress) }); err != nil || rep == nil {
		writeOrStream(w, st, 500, "The check failed unexpectedly. Try again later.")
		return
	}
	s.domains.put(host, rep)
	if st != nil {
		st.send(map[string]any{"event": "result", "result": rep})
		return
	}
	writeJSON(w, 200, rep)
}

func (s *server) handleBulk(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Hosts []string `json:"hosts"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		writeJSON(w, 400, map[string]string{"error": "Send a JSON body like {\"hosts\": [\"example.com\"]}."})
		return
	}
	seen, hosts, bad := map[string]bool{}, []string{}, []check.Summary{}
	for _, h := range in.Hosts {
		n, err := check.NormalizeHost(h)
		if err != nil {
			if strings.TrimSpace(h) != "" {
				bad = append(bad, check.Summary{Host: strings.TrimSpace(h), Verdict: "error", Error: err.Error()})
			}
			continue
		}
		if !seen[n] {
			seen[n] = true
			hosts = append(hosts, n)
		}
	}
	if len(hosts) == 0 {
		writeJSON(w, 400, map[string]string{"error": "Add at least one domain."})
		return
	}
	if len(hosts) > maxBulk {
		writeJSON(w, 400, map[string]string{"error": fmt.Sprintf("Up to %d domains per run here. For more, use the free command-line tool.", maxBulk)})
		return
	}
	if !s.limBulk.allow(clientIP(r), 1) {
		writeJSON(w, 429, map[string]string{"error": "You've run a few bulk checks already. Wait a few minutes, or use the command-line tool for big lists."})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 100*time.Second)
	defer cancel()
	out := make([]check.Summary, len(hosts))
	var wg sync.WaitGroup
	work := make(chan int)
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range work {
				select {
				case s.sem <- struct{}{}:
				case <-ctx.Done():
					out[i] = check.Summary{Host: hosts[i], Verdict: "error", Error: "timed out"}
					continue
				}
				var sum check.Summary
				if err := check.Safely("bulk check", func() { sum = check.Summarize(s.httpsCheck(ctx, hosts[i], false)) }); err != nil {
					sum = check.Summary{Host: hosts[i], Verdict: "error", Error: "the check failed unexpectedly"}
				}
				out[i] = sum
				<-s.sem
			}
		}()
	}
	for i := range hosts {
		work <- i
	}
	close(work)
	wg.Wait()
	log.Printf("bulk n=%d", len(hosts))
	writeJSON(w, 200, map[string]any{"results": append(out, bad...)})
}

func (s *server) handleDiscover(w http.ResponseWriter, r *http.Request) {
	host, err := check.NormalizeHost(r.URL.Query().Get("domain"))
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	if c, ok := s.discovers.get(host); ok {
		writeJSON(w, 200, c)
		return
	}
	if !s.limDiscover.allow(clientIP(r), 1) {
		tooMany(w)
		return
	}
	cdone, ok := acquire(w, s.ctSem, 20*time.Second)
	if !ok {
		return
	}
	defer cdone()
	d, err := check.Discover(r.Context(), host, 200)
	if err != nil {
		writeJSON(w, 502, map[string]string{"error": err.Error()})
		return
	}
	ictx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	s.ck.IssuerKeys(ictx, d, 6)
	cancel()
	s.discovers.put(host, d)
	writeJSON(w, 200, d)
}

// handleBadge returns a small SVG status badge for READMEs and websites.
func (s *server) handleBadge(w http.ResponseWriter, r *http.Request) {
	host, err := check.NormalizeHost(r.URL.Query().Get("host"))
	label, color := "invalid domain", "#6b6b6b"
	if err == nil {
		res, ok := s.checks.get(host)
		if !ok && s.limBadge.allow(clientIP(r), 1) {
			ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
			res = s.httpsCheck(ctx, host, false)
			cancel()
			ok = true
		}
		switch {
		case !ok:
			label = "try later"
		case res.Verdict == "error":
			label = "unreachable"
		case len(res.Platforms) > 0 && res.Platforms[0].Status == "blocked":
			label, color = "P-256 root", "#c8463c"
		case res.P256CA == "affected":
			label, color = "P-256 CA", "#c8463c"
		case res.P256CA == "at-risk":
			label, color = "at risk", "#b8862b"
		case res.HybridPQ != nil && *res.HybridPQ:
			label, color = "PQ ready", "#2f8a5b"
		default:
			label, color = "ready", "#2f8a5b"
		}
	}
	w.Header().Set("Content-Type", "image/svg+xml")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Write([]byte(badgeSVG("PostCurve", label, color)))
}

func textWidth(s string) int { return len(s)*7 + 12 }

func badgeSVG(left, right, color string) string {
	lw, rw := textWidth(left), textWidth(right)
	tw := lw + rw
	return fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="20" role="img" aria-label="%s: %s"><title>%s: %s</title><rect width="%d" height="20" rx="3" fill="#111"/><rect x="%d" width="%d" height="20" rx="3" fill="%s"/><rect x="%d" width="6" height="20" fill="%s"/><g fill="#f2f2ef" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11"><text x="%d" y="14">%s</text><text x="%d" y="14">%s</text></g></svg>`,
		tw, html.EscapeString(left), html.EscapeString(right), html.EscapeString(left), html.EscapeString(right),
		tw, lw, rw, color, lw, color, 6, html.EscapeString(left), lw+6, html.EscapeString(right))
}

// signup is one "watch my domains" request from the site.
type signup struct {
	Email   string    `json:"email"`
	Count   string    `json:"count,omitempty"`
	Role    string    `json:"role,omitempty"`
	Domains string    `json:"domains,omitempty"`
	At      time.Time `json:"at"`
}

func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (s *server) handleInterest(w http.ResponseWriter, r *http.Request) {
	if !s.limForm.allow(clientIP(r), 1) {
		tooMany(w)
		return
	}
	var in signup
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad request"})
		return
	}
	a, err := mail.ParseAddress(strings.TrimSpace(in.Email))
	if err != nil || !strings.Contains(a.Address, ".") {
		writeJSON(w, 400, map[string]string{"error": "Enter a valid email address."})
		return
	}
	in.Email = a.Address
	in.Count, in.Role, in.Domains = clip(in.Count, 32), clip(in.Role, 48), clip(in.Domains, 2000)
	in.At = time.Now().UTC()
	line, _ := json.Marshal(in)
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	f, err := os.OpenFile(filepath.Join(s.dataDir, "interest.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "Couldn't save that. Please try again."})
		return
	}
	defer f.Close()
	f.Write(append(line, '\n'))
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *server) handleExport(w http.ResponseWriter, r *http.Request) {
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if s.admin == "" || subtle.ConstantTimeCompare([]byte(tok), []byte(s.admin)) != 1 {
		writeJSON(w, 401, map[string]string{"error": "unauthorized"})
		return
	}
	http.ServeFile(w, r, filepath.Join(s.dataDir, "interest.jsonl"))
}

func (s *server) handleChain(w http.ResponseWriter, r *http.Request) {
	if !s.limCheck.allow(clientIP(r), 1) {
		tooMany(w)
		return
	}
	var in struct {
		PEM string `json:"pem"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		writeJSON(w, 400, map[string]string{"error": "Send a JSON body like {\"pem\": \"-----BEGIN CERTIFICATE-----...\"} (up to 64 KB)."})
		return
	}
	res, err := s.ck.CheckChain(in.PEM)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, res)
}

func (s *server) handleKeys(w http.ResponseWriter, r *http.Request) {
	if !s.limKeys.allow(clientIP(r), 1) {
		tooMany(w)
		return
	}
	q := r.URL.Query()
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	var rep *check.KeysReport
	var err error
	switch {
	case q.Get("github") != "":
		rep, err = s.ck.CheckAccountKeys(ctx, "github", q.Get("github"))
	case q.Get("gitlab") != "":
		rep, err = s.ck.CheckAccountKeys(ctx, "gitlab", q.Get("gitlab"))
	case q.Get("email") != "":
		rep, err = s.ck.CheckEmailKeys(ctx, q.Get("email"))
	default:
		err = errors.New("add ?github=USER, ?gitlab=USER or ?email=ADDRESS")
	}
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, 200, rep)
}

func (s *server) handleFix(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	host := ""
	if h, err := check.NormalizeHost(q.Get("host")); err == nil {
		host = h
	}
	need := check.FixNeeds{CA: q.Get("ca") == "1", Key: q.Get("key") == "1", PQ: q.Get("pq") == "1"}
	if !need.CA && !need.Key && !need.PQ {
		need = check.FixNeeds{CA: true, Key: true, PQ: true}
	}
	sv := q.Get("server")
	if sv == "" {
		writeJSON(w, 200, map[string]any{"servers": check.FixServers})
		return
	}
	steps := check.FixSteps(sv, host, need)
	if len(steps) == 0 {
		writeJSON(w, 400, map[string]string{"error": "unknown server"})
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=3600")
	writeJSON(w, 200, map[string]any{"server": sv, "host": host, "steps": steps})
}

// cachedOrCheck returns the cached HTTPS result, running a check if needed.
func (s *server) cachedOrCheck(w http.ResponseWriter, r *http.Request) (*check.Result, bool) {
	host, err := check.NormalizeHost(r.URL.Query().Get("host"))
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return nil, false
	}
	if c, ok := s.checks.get(host); ok {
		return c, true
	}
	if !s.limCheck.allow(clientIP(r), 1) {
		tooMany(w)
		return nil, false
	}
	done, ok := s.slot(w)
	if !ok {
		return nil, false
	}
	defer done()
	ctx, cancel := context.WithTimeout(r.Context(), 40*time.Second)
	defer cancel()
	return s.httpsCheck(ctx, host, false), true
}

func (s *server) handleCBOM(w http.ResponseWriter, r *http.Request) {
	res, ok := s.cachedOrCheck(w, r)
	if !ok {
		return
	}
	var domains []*check.DomainReport
	if d, ok := s.domains.get(res.Host); ok {
		domains = append(domains, d)
	}
	w.Header().Set("Content-Disposition", `attachment; filename="postcurve-`+res.Host+`.cdx.json"`)
	writeJSON(w, 200, check.BuildCBOM([]*check.Result{res}, domains, "api"))
}

// handleReport serves the printable report for one host (checking it if
// needed) or for up to maxBulk hosts from recent results. With print=1 the
// page opens the print dialog, so the website's PDF button lands on it.
func (s *server) handleReport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	raw := q["host"]
	if len(raw) == 0 || len(raw) > maxBulk {
		reportError(w, 400, fmt.Sprintf("Give between 1 and %d sites.", maxBulk))
		return
	}
	var results []*check.Result
	if len(raw) == 1 {
		res, ok := s.cachedOrCheck(htmlErrors{w}, r)
		if !ok {
			return
		}
		results = append(results, res)
	} else {
		seen := map[string]bool{}
		for _, h := range raw {
			n, err := check.NormalizeHost(h)
			if err != nil || seen[n] {
				continue
			}
			seen[n] = true
			res, ok := s.checks.get(n)
			if !ok {
				res = &check.Result{Host: n, Verdict: "error", Summary: "Not in recent results.", Error: "Check this site again, then make the report."}
			}
			results = append(results, res)
		}
		if len(results) == 0 {
			reportError(w, 400, "None of those look like site names.")
			return
		}
	}
	var domains []*check.DomainReport
	for _, res := range results {
		if d, ok := s.domains.get(res.Host); ok {
			domains = append(domains, d)
		}
	}
	page, err := check.ReportHTMLWith(results, domains, s.site, check.ReportOptions{AutoPrint: q.Get("print") == "1"})
	if err != nil {
		reportError(w, 500, "Couldn't build the report.")
		return
	}
	setReportHeaders(w)
	w.Write([]byte(page))
}

func setReportHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src data:; script-src 'sha256-"+check.ReportScriptHash+"'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
}

// htmlErrors turns the JSON errors that shared helpers write into a small page,
// since the report opens in a browser tab.
type htmlErrors struct{ http.ResponseWriter }

func (h htmlErrors) WriteHeader(code int) {
	if code >= 400 {
		h.ResponseWriter.Header().Set("Content-Type", "text/html; charset=utf-8")
	}
	h.ResponseWriter.WriteHeader(code)
}

func (h htmlErrors) Write(b []byte) (int, error) {
	if strings.HasPrefix(h.ResponseWriter.Header().Get("Content-Type"), "text/html") {
		var e struct{ Error string }
		if json.Unmarshal(b, &e) == nil && e.Error != "" {
			return h.ResponseWriter.Write([]byte(errorPage(e.Error)))
		}
	}
	return h.ResponseWriter.Write(b)
}

func reportError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	w.Write([]byte(errorPage(msg)))
}

func errorPage(msg string) string {
	return `<!doctype html><meta charset="utf-8"><title>PostCurve report</title><body style="font:15px/1.5 system-ui,sans-serif;max-width:36rem;margin:4rem auto;padding:0 1rem;color:#1c1c1a"><h1 style="font:400 28px Georgia,serif">No report yet</h1><p>` + template.HTMLEscapeString(msg) + `</p></body>`
}

func (s *server) handleAttest(w http.ResponseWriter, r *http.Request) {
	if s.signer == nil {
		writeJSON(w, 503, map[string]string{"error": "Signing isn't available right now."})
		return
	}
	res, ok := s.cachedOrCheck(w, r)
	if !ok {
		return
	}
	jws, err := s.signer.Sign(res.Host, "https", res)
	if err != nil {
		writeJSON(w, 500, map[string]string{"error": "Couldn't sign the result."})
		return
	}
	w.Header().Set("Content-Type", "application/jose")
	w.Header().Set("Content-Disposition", `attachment; filename="postcurve-`+res.Host+`.jws"`)
	w.Write([]byte(jws))
}

func (s *server) handleJWKS(w http.ResponseWriter, r *http.Request) {
	if s.signer == nil {
		writeJSON(w, 503, map[string]string{"error": "Signing isn't available right now."})
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=3600")
	writeJSON(w, 200, s.signer.JWKS())
}
