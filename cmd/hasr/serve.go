package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/mohaxad/hasr/internal/discover"
	"github.com/mohaxad/hasr/internal/model"
	"github.com/mohaxad/hasr/internal/output"
)

// Hosted limits (plan §5.3 "Hosted" column, §8): external light profile only.
// Not configurable from the request on purpose.
var hostedConfig = discover.Config{
	Depth: 2, MaxHosts: 300, MaxApexes: 10, Ports: []int{443}, Budget: 5 * time.Minute,
	SourceTimeout: 60 * time.Second, // no Targets, Orgs, CIDRs or Sweep
	PublicOnly:    true,             // always: anyone on the Internet picks the domain
}

// scanRequest is what the Worker sends to POST /scan.
type scanRequest struct {
	JobID    string   `json:"job_id"`
	Seeds    []string `json:"seeds"`
	Callback string   `json:"callback"` // base URL; hasr appends /progress, /files/<name>, /done
	Token    string   `json:"token"`    // per-job bearer token for the callback
	OptOut   []string `json:"opt_out"`  // opted-out domains; never scanned, even when found mid-crawl
}

// progressRow is one probed endpoint, before classification.
type progressRow struct {
	Host        string `json:"host"`
	Port        int    `json:"port"`
	TLS         string `json:"tls,omitempty"`
	KeyExchange string `json:"key_exchange,omitempty"`
	CDN         string `json:"cdn,omitempty"`
	Error       string `json:"error,omitempty"`
}

var (
	domainRE = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+([a-z]{2,63}|xn--[a-z0-9-]{1,59})$`)
	jobRE    = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)
)

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", ":8080", "listen address")
	timeout := fs.Duration("timeout", 10*time.Second, "per handshake / DNS / HTTP request")
	_ = fs.Parse(args)

	ua := "hasr/" + version + " (+https://hasr.alshehri.dev/opt-out)"
	var busy atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ping", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	mux.HandleFunc("POST /scan", func(w http.ResponseWriter, r *http.Request) {
		var req scanRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if err := req.validate(); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if !busy.CompareAndSwap(false, true) { // one container per job; refuse a second one
			http.Error(w, "busy", http.StatusConflict)
			return
		}
		go func() {
			defer busy.Store(false)
			runHosted(req, *timeout, ua)
		}()
		w.WriteHeader(http.StatusAccepted)
	})
	log.Printf("hasr %s: serving on %s", version, *addr)
	return http.ListenAndServe(*addr, mux)
}

func (r *scanRequest) validate() error {
	if !jobRE.MatchString(r.JobID) || r.Token == "" {
		return fmt.Errorf("bad job id or token")
	}
	u, err := url.Parse(r.Callback)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("bad callback")
	}
	if len(r.Seeds) != 1 {
		return fmt.Errorf("exactly one domain")
	}
	d := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(r.Seeds[0])), ".")
	if !domainRE.MatchString(d) || len(d) > 253 || net.ParseIP(d) != nil {
		return fmt.Errorf("bad domain")
	}
	// A public suffix (com.sa, github.io) would crawl or opt out everyone under it.
	if _, err := publicsuffix.EffectiveTLDPlusOne(d); err != nil {
		return fmt.Errorf("public suffix, not a domain")
	}
	r.Seeds[0] = d
	return nil
}

// runHosted runs one hosted scan and reports to the Worker. Progress is a
// full snapshot every few seconds; the Worker keeps the latest.
func runHosted(req scanRequest, timeout time.Duration, ua string) {
	post := func(path, ctype string, body []byte) {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		hr, _ := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(req.Callback, "/")+path, bytes.NewReader(body))
		hr.Header.Set("Authorization", "Bearer "+req.Token)
		hr.Header.Set("Content-Type", ctype)
		resp, err := http.DefaultClient.Do(hr)
		if err != nil {
			log.Printf("job %s: callback %s: %v", req.JobID, path, err)
			return
		}
		resp.Body.Close()
		if resp.StatusCode >= 300 {
			log.Printf("job %s: callback %s: %s", req.JobID, path, resp.Status)
		}
	}
	postJSON := func(path string, v any) {
		b, _ := json.Marshal(v)
		post(path, "application/json", b)
	}

	var mu sync.Mutex
	rows := []progressRow{}
	cfg := hostedConfig
	cfg.Seeds = req.Seeds
	cfg.OptOut = req.OptOut
	cfg.OnEndpoint = func(e model.Endpoint) {
		row := progressRow{Host: e.Host, Port: e.Port, CDN: e.TerminatedBy, Error: e.Error}
		if e.TLS != nil {
			row.TLS, row.KeyExchange = e.TLS.Version, e.TLS.KeyExchange
		}
		mu.Lock()
		rows = append(rows, row)
		mu.Unlock()
	}
	started := time.Now()
	snapshot := func(phase string) map[string]any {
		mu.Lock()
		defer mu.Unlock()
		return map[string]any{"phase": phase, "elapsed_s": int(time.Since(started).Seconds()), "endpoints": append([]progressRow{}, rows...)}
	}

	done := make(chan struct{})
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				postJSON("/progress", snapshot("scanning"))
			}
		}
	}()
	postJSON("/progress", snapshot("scanning"))

	log.Printf("job %s: scanning %s", req.JobID, req.Seeds[0])
	ctx, cancel := context.WithTimeout(context.Background(), cfg.Budget+2*time.Minute) // budget stops discovery; this bounds the rest
	defer cancel()
	inv, err := runScan(ctx, cfg, false, timeout, ua)
	close(done)
	postJSON("/progress", snapshot("writing"))
	if err != nil {
		postJSON("/done", map[string]any{"ok": false, "error": err.Error()})
		return
	}
	dir, err := os.MkdirTemp("", "hasr-"+req.JobID)
	if err != nil {
		postJSON("/done", map[string]any{"ok": false, "error": err.Error()})
		return
	}
	defer os.RemoveAll(dir)
	if err := output.WriteAll(dir, inv); err != nil {
		postJSON("/done", map[string]any{"ok": false, "error": err.Error()})
		return
	}
	entries, _ := os.ReadDir(dir)
	var files []string
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil || e.IsDir() {
			continue
		}
		post("/files/"+url.PathEscape(e.Name()), "application/octet-stream", b)
		files = append(files, e.Name())
	}
	postJSON("/done", map[string]any{"ok": true, "files": files, "endpoints": len(inv.Endpoints)})
	log.Printf("job %s: done, %d endpoints, %d files", req.JobID, len(inv.Endpoints), len(files))
}
