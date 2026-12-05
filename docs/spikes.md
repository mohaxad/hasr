# Day-1 spikes (plan §4.2) — 2026-12-05

Run locally on macOS arm64, go1.27.4. Spikes 1 and 2 (container egress) are for the Worker/Container phase and were not run.

## Spike 4: do tlsx, subfinder, dnsx, httpx and cdncheck link into one Go module?

**Yes.** `go get` resolved all five at once with no version conflicts:

| Library | Version | Package used |
|---|---|---|
| tlsx | v1.5.1 | `pkg/tlsx`, `pkg/tlsx/clients` |
| subfinder | v2.17.0 | `pkg/passive`, `pkg/subscraping` (one agent per source, so coverage is per source) |
| dnsx | v1.3.1 | `libs/dnsx` |
| httpx | v1.13.0 | `common/httpx` (the client, not the runner) |
| cdncheck | v1.4.0 | root package |

- The `hasr` binary is about 54 MB (darwin/arm64, not stripped). A clean build takes about 50 s.
- None of the linked packages calls ProjectDiscovery cloud endpoints, because Hasr uses the library packages and not their runners (which do the update checks). cdncheck's `init()` dials a UDP socket to 2001:4860:4860::8888. A UDP dial sends no packet.
- Licence scan of every linked module: none is GPL or AGPL. One is MPL-2.0 (`retryablehttp-go`, unmodified), listed in NOTICE.
- **No subprocess fallback was needed.**

## Spike 3: does the probe report the hybrid group?

Through the tlsx library (ctls mode, Go's TLS stack), then the same result through `hasr scan --targets … --offline`:

| Host | TLS | Negotiated group | Second handshake offering only X25519MLKEM768 | Leaf key | Priority |
|---|---|---|---|---|---|
| pq.cloudflareresearch.com | 1.3 | **X25519MLKEM768** | not needed | ECDSA P-256 | P4 |
| github.com (classical control) | 1.3 | **X25519** | **failed** (handshake_failure), so the server does not accept the hybrid group | ECDSA P-256 | P2 |

- tlsx's `key_exchange` field (`ConnectionState.CurveID`) works as the plan expected.
- `TLSGroups` restricts the offered groups (ctls mode only). The second, restricted handshake can tell "server prefers classical" apart from "server cannot do hybrid".
- Codepoints checked against IANA today: X25519MLKEM768 = 4588 (0x11EC), SecP256r1MLKEM768 = 4587, SecP384r1MLKEM1024 = 4589 (all RFC 10024), X25519Kyber768Draft00 = 25497 (obsolete). These are in `rules/rules.yaml`.
- Not done: cross-check with pqcscan (not installed) and with the Cloudflare Radar API (needs a token). Worth doing before release.

## Free historical-DNS sources (first-release requirement)

Checked without keys on 2026-12-05:

| Source | Answers without a key? | Used as |
|---|---|---|
| urlscan.io search | yes, but only the last 30 days | name + IP at scan time (`historical-dns`) |
| AlienVault OTX passive DNS | **no** (403 "Authentication required") | used when `HASR_OTX_KEY` is set, otherwise listed as skipped |
| ThreatMiner | down (HTTP 522) | not used |
| HackerTarget hostsearch | yes (small quota) | subfinder `hackertarget` source (names) |
| Wayback CDX, Common Crawl | yes, but slow (Common Crawl and Wayback each timed out in one of the two runs) | subfinder `waybackarchive`, `commoncrawl` |
| RIPEstat (searchcomplete, network-info, as-overview, announced-prefixes) | yes | owned ranges: `--org` and IP → holder |

Result: without a key, the only real *historical* IP source is urlscan, and it covers 30 days. OTX with a free key is the useful one. This limit is shown in the coverage section (`sources[]`).

## First real run: alshehri.dev (owner's domain)

`hasr scan alshehri.dev --depth 2 --max-hosts 20 --budget 6m` took 30 s:

- 15 in-scope names under the apex: 6 resolve and were probed, 9 no longer resolve (found in CT; flagged "retired? confirm decommissioned").
- All 6 endpoints: TLS 1.3, **X25519MLKEM768**, ECDSA leaf, behind Cloudflare. TLS is terminated by Cloudflare, which is recorded as a third-party vendor. Priority P4 for all.
- Third parties: 2 Cloudflare NS hosts, 3 Cloudflare MX hosts. No candidates.
- No SANs were expanded: every certificate is issued by Cloudflare, so the shared-certificate rule applies, as designed.
- Sources: crt.sh 11 names, Cert Spotter 38 records (18 certificates kept), THC 15, HackerTarget 5. Anubis, hudsonrock, scanmalware and urlscan answered with 0. Common Crawl timed out in run 1 and Wayback in run 2. OTX was skipped (no key). 1 of 16 DNS queries timed out at 9.9.9.9.

Full outputs were kept out of the repo.
