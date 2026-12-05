// Command hasr builds a cryptographic inventory: discover → probe →
// classify → write. See docs/plans/PLAN.md.
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"

	"github.com/mohaxad/hasr/internal/classify"
	"github.com/mohaxad/hasr/internal/discover"
	"github.com/mohaxad/hasr/internal/model"
	"github.com/mohaxad/hasr/internal/output"
	"github.com/mohaxad/hasr/internal/probe"
)

// version is set at release: -ldflags "-X main.version=v0.1.0".
var version = "dev"

const usage = `hasr — cryptographic inventory (حصر)

usage:
  hasr scan <domain...> [flags]   discover, probe, classify; write the inventory, CBOM, workbook and report into --out
  hasr serve [-addr :8080]          HTTP server for the hosted container (light external profile only)
  hasr version

scan flags:
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version":
		fmt.Println("hasr", version)
	case "scan":
		if err := scan(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "hasr:", err)
			os.Exit(1)
		}
	case "serve":
		if err := serve(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, "hasr:", err)
			os.Exit(1)
		}
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

func scan(args []string) error {
	fs := flag.NewFlagSet("scan", flag.ExitOnError)
	targets := fs.String("targets", "", "file of extra targets: host, host:port, ip[:port] or CIDR per line (probed, in scope; also allows private addresses)")
	offline := fs.Bool("offline", false, "no third-party lookups (CT, passive, RIPEstat); only DNS and the targets themselves")
	depth := fs.Int("depth", 3, "crawl depth from the seeds")
	maxHosts := fs.Int("max-hosts", 5000, "most hosts to probe")
	maxApexes := fs.Int("max-apexes", 50, "most registrable domains to accept")
	out := fs.String("out", "hasr-report", "output directory")
	previous := fs.String("previous", "", "earlier inventory.xlsx: its human-entered columns are carried into the new workbook")
	ports := fs.String("ports", "443", "comma-separated TLS ports")
	strict := fs.Bool("strict", false, "never auto-accept a new domain; list it as a candidate")
	sweep := fs.Bool("sweep", false, "PTR + 443 sweep of owned address ranges (--cidr or found via --org)")
	budget := fs.Duration("budget", 0, "stop discovery after this long (0 = no limit)")
	timeout := fs.Duration("timeout", 10*time.Second, "per handshake / DNS / HTTP request")
	ua := fs.String("user-agent", "hasr/"+version+" (+https://github.com/mohaxad/hasr)", "User-Agent sent to targets and sources")
	var orgs, cidrs list
	fs.Var(&orgs, "org", "institution's legal name (repeatable): enables organisation matching, crt.sh O= and RIPEstat search")
	fs.Var(&cidrs, "cidr", "address range the institution owns (repeatable; also allows private addresses)")
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage); fs.PrintDefaults() }

	// Accept flags before or after the domains.
	var seeds []string
	for {
		if err := fs.Parse(args); err != nil {
			return err
		}
		if fs.NArg() == 0 {
			break
		}
		seeds = append(seeds, fs.Arg(0))
		args = fs.Args()[1:]
	}
	var portList []int
	for _, p := range strings.Split(*ports, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(p))
		if err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("bad port %q", p)
		}
		portList = append(portList, n)
	}
	var tgts []discover.Target
	if *targets != "" {
		var err error
		if tgts, err = readTargets(*targets, *maxHosts); err != nil {
			return err
		}
	}
	if len(seeds) == 0 && len(tgts) == 0 {
		fs.Usage()
		return fmt.Errorf("give at least one domain or --targets")
	}

	cfg := discover.Config{Seeds: seeds, Targets: tgts, Orgs: orgs, CIDRs: cidrs, Depth: *depth, MaxHosts: *maxHosts,
		MaxApexes: *maxApexes, Ports: portList, Strict: *strict, Sweep: *sweep, Budget: *budget, SourceTimeout: 90 * time.Second,
		// Seed-only scans connect to public addresses only; --targets/--cidr
		// mean the user is inventorying their own internal network.
		PublicOnly: *targets == "" && len(cidrs) == 0}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	fmt.Fprintf(os.Stderr, "hasr %s: scanning %s (depth %d, max %d hosts)\n", version, strings.TrimSpace(strings.Join(seeds, " ")+" "+*targets), *depth, *maxHosts)
	inv, err := runScan(ctx, cfg, *offline, *timeout, *ua)
	if err != nil {
		return err
	}
	if err := output.WriteAllWith(*out, inv, output.Options{Previous: *previous}); err != nil {
		return err
	}
	summary(inv, *out)
	return nil
}

// runScan is the pipeline shared by `hasr scan` and `hasr serve`:
// discover (with probing) → inventory → classify. Writing is left to the caller.
func runScan(ctx context.Context, cfg discover.Config, offline bool, timeout time.Duration, ua string) (*model.Inventory, error) {
	gologger.DefaultLogger.SetMaxLevel(levels.LevelSilent) // ProjectDiscovery libraries are chatty
	var dialer *net.Dialer
	if cfg.PublicOnly {
		dialer = discover.GuardDialer(timeout)
	}
	prober, err := probe.New(timeout, dialer)
	if err != nil {
		return nil, err
	}
	deps, err := discover.Live(discover.LiveOptions{Prober: prober, Timeout: timeout, UserAgent: ua,
		Offline: offline, OTXKey: os.Getenv("HASR_OTX_KEY"), Dialer: dialer})
	if err != nil {
		return nil, err
	}
	started := time.Now().UTC()
	res := discover.Run(ctx, cfg, deps)
	inv := &model.Inventory{
		Schema: model.SchemaVersion, Tool: "hasr", ToolVersion: version, Started: started, Finished: time.Now().UTC(),
		Seeds: cfg.Seeds, Orgs: res.Orgs, Sources: res.Sources, Endpoints: res.Endpoints, Certificates: res.Certificates, Graph: res.Graph,
		Limits: model.Limits{Depth: cfg.Depth, MaxHosts: cfg.MaxHosts, MaxApexes: cfg.MaxApexes, Ports: cfg.Ports, Offline: offline, Sweep: cfg.Sweep, CIDRs: cfg.CIDRs},
	}
	if cfg.Budget > 0 {
		inv.Limits.Budget = cfg.Budget.String()
	}
	classify.Default().Classify(inv)
	return inv, nil
}

func readTargets(path string, max int) ([]discover.Target, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []discover.Target
	sc := bufio.NewScanner(f)
	for sc.Scan() && len(out) < max {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if ip, n, err := net.ParseCIDR(line); err == nil {
			for a := ip.Mask(n.Mask); n.Contains(a) && len(out) < max; a = next(a) {
				out = append(out, discover.Target{Host: a.String()})
			}
			continue
		}
		t := discover.Target{Host: line}
		if h, p, err := net.SplitHostPort(line); err == nil {
			n, err := strconv.Atoi(p)
			if err != nil {
				return nil, fmt.Errorf("%s: bad port in %q", path, line)
			}
			t = discover.Target{Host: h, Port: n}
		}
		out = append(out, t)
	}
	return out, sc.Err()
}

func next(ip net.IP) net.IP {
	out := append(net.IP(nil), ip...)
	for i := len(out) - 1; i >= 0; i-- {
		if out[i]++; out[i] != 0 {
			break
		}
	}
	return out
}

func summary(inv *model.Inventory, dir string) {
	states := map[model.ScopeState]int{}
	for _, n := range inv.Graph.Nodes {
		if n.Type == model.NodeHost {
			states[n.State]++
		}
	}
	prio := map[string]int{}
	ok := 0
	for _, e := range inv.Endpoints {
		if e.Assessment != nil {
			ok++
			prio[e.Assessment.Priority]++
		}
	}
	fmt.Fprintf(os.Stderr, "hosts: %d in scope, %d candidates, %d third parties\n", states[model.InScope], states[model.Candidate], states[model.ThirdParty])
	fmt.Fprintf(os.Stderr, "endpoints: %d probed, %d answered TLS; priority P1 %d, P2 %d, P3 %d, P4 %d\n", len(inv.Endpoints), ok, prio["P1"], prio["P2"], prio["P3"], prio["P4"])
	for _, s := range inv.Sources {
		state := fmt.Sprintf("%d/%d answered, %d results", s.Answered, s.Queries, s.Results)
		if s.Skipped != "" {
			state = "skipped: " + s.Skipped
		}
		fmt.Fprintf(os.Stderr, "  source %-14s %s\n", s.Name, state)
	}
	fmt.Fprintf(os.Stderr, "wrote inventory.json, graph.json, inventory.cbom.json, inventory.xlsx and report.html in %s\n", dir)
}
