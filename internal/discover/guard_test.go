package discover

import (
	"context"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mohaxad/hasr/internal/model"
)

func TestBlocked(t *testing.T) {
	for _, ip := range []string{"169.254.169.254", "10.0.0.1", "::ffff:10.0.0.1", "127.0.0.1", "::1", "192.168.1.1", "172.16.0.1",
		"100.64.0.1", "0.1.2.3", "0.0.0.0", "::", "255.255.255.255", "224.0.0.1", "fe80::1", "fd00::1", "::ffff:169.254.169.254", "nonsense"} {
		if !Blocked(ip) {
			t.Errorf("%s not blocked", ip)
		}
	}
	for _, ip := range []string{"1.1.1.1", "2606:4700:4700::1111", "192.0.2.1"} {
		if Blocked(ip) {
			t.Errorf("%s blocked", ip)
		}
	}
}

// TestGuardDialerRefuses dials a listening loopback socket: the guard must
// refuse it before connecting.
func TestGuardDialerRefuses(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, err = GuardDialer(time.Second).DialContext(context.Background(), "tcp", ln.Addr().String())
	if err == nil || !strings.Contains(err.Error(), "not a public address") {
		t.Fatalf("loopback dial not refused: %v", err)
	}
	for _, a := range []string{"169.254.169.254:80", "10.0.0.1:443", "[::ffff:10.0.0.1]:443"} {
		if _, err := GuardDialer(time.Second).Dial("tcp", a); err == nil || !strings.Contains(err.Error(), "not a public address") {
			t.Errorf("%s not refused: %v", a, err)
		}
	}
}

// TestPublicOnlySkipsPrivate: a name under the seed resolving to a private
// or metadata address is never probed in public-only mode.
func TestPublicOnlySkipsPrivate(t *testing.T) {
	w := bankWorld()
	w.dns["internal.bank.example"] = DNS{A: []string{"10.0.0.5"}}
	w.dns["meta.bank.example"] = DNS{A: []string{"169.254.169.254"}}
	w.sources["fake-ct"]["bank.example"] = append(w.sources["fake-ct"]["bank.example"],
		Lead{Name: "internal.bank.example", Via: model.ViaCT}, Lead{Name: "meta.bank.example", Via: model.ViaCT})
	r := Run(context.Background(), Config{Seeds: []string{"bank.example"}, PublicOnly: true}, w.deps())
	for _, h := range []string{"internal.bank.example", "meta.bank.example"} {
		if w.wasProbed(h) {
			t.Errorf("%s probed", h)
		}
		if n := node(r, "host:"+h); n == nil || n.Reason != "scope-private-address" {
			t.Errorf("%s: %+v", h, n)
		}
	}
	if !w.wasProbed("www.bank.example") {
		t.Error("public host not probed")
	}
}

// TestOptOutMidCrawl: an apex found mid-crawl that opted out is never
// probed or expanded; same for a seed that is a public suffix.
func TestOptOutMidCrawl(t *testing.T) {
	w := bankWorld()
	r := Run(context.Background(), Config{Seeds: []string{"bank.example"}, OptOut: []string{"online-bank.example"}}, w.deps())
	if w.wasProbed("online-bank.example") || w.wasProbed("pay.online-bank.example") {
		t.Error("opted-out apex probed")
	}
	if n := node(r, "apex:online-bank.example"); n != nil {
		t.Errorf("opted-out apex accepted: %+v", n)
	}
	if n := node(r, "host:online-bank.example"); n == nil || n.Reason != "scope-opted-out" {
		t.Errorf("opted-out host: %+v", n)
	}

	w = bankWorld()
	r = Run(context.Background(), Config{Seeds: []string{"com.sa", "github.io"}}, w.deps())
	if len(w.probed) != 0 || len(r.Graph.Nodes) != 0 {
		t.Errorf("public-suffix seed used: probed %v, nodes %d", w.probed, len(r.Graph.Nodes))
	}
}

func TestCSPHosts(t *testing.T) {
	h := http.Header{}
	h.Add("Content-Security-Policy", "default-src 'self' https://cdn.bank.example; img-src *.img.example data:; script-src 'sha256-a.b'")
	got := strings.Join(cspHosts(h), ",")
	if got != "cdn.bank.example,img.example" {
		t.Errorf("cspHosts = %q", got)
	}
}
