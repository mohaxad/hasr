# Hasr (حصر) — open-source cryptographic inventory for SAMA-regulated institutions

Plan only. No product code, repo or deployment exists yet.
Researched 2026-12-05. Working name "Hasr" is the circular's own word for inventory (حصر).

Legend used throughout: **[V]** verified today against a primary source (URL in Sources) · **[S]** secondary source only · **[M]** from memory, not re-checked · **[?]** unknown, needs a spike or a decision.

---

## 1. What the circular actually requires

### 1.1 Primary text [V]

Read in full on the SAMA Rulebook in English (marked "Translated Document") and in the signed Arabic original (PDF).

- No. 482021280, dated 27/8/2026 (14/3/1448H), status In-Force, signed by the Deputy Governor for Supervision.
- **Distribution list (Arabic original):** all banks operating in the Kingdom; credit information companies; finance companies; payment services companies; SAMA-licensed entities supporting finance activity.
  **Insurers are not on the list.** The brief said "banks/fintechs/insurers": drop insurers from the target audience.
- Four measures:

| # | Requirement (English translation) | Deadline |
|---|---|---|
| First | Enterprise-level assessment of quantum computing risks, aligned with enterprise risk management procedures, with action plans. Covers "without limitation" operational, legal, regulatory and strategic risks, including human resources. | End of Q1 2027 |
| Second | "Ensure the accuracy and comprehensiveness of the procedures for identifying and classifying all cryptographic assets of the financial institution", taking into consideration at a minimum: (a) "Identify the data, systems, and services associated with cryptographic assets and classify them in terms of sensitivity and priority for migration to quantum-resistant cryptographic solutions"; (b) "Assess the level of cryptographic resilience of priority assets and identify constraints, challenges, and dependencies on third parties." | End of Q4 2026 |
| Third | Plans and initiatives to reach "the required level of cryptographic resilience or appropriate alternative solutions for all priority assets", in line with the outcomes of Second. | None stated |
| Fourth | Quantum computing risks as a standing item for periodic monitoring by the Information Security Supervisory Committee and the board Risk Committee, where applicable; challenges and recommendations reported to the Board. | None stated |

- Contact for questions: Executive Department of Operational Resilience Control, CFC@SAMA.GOV.SA.

### 1.2 What the text does not say [V]

- It names **no algorithm**. "AES need not be replaced" and "no full PQC migration deadline" are not statements in the circular; they follow from its silence and from NIST guidance. Do not attribute them to SAMA.
- It gives **no field list, no template, no file format**, and no instruction to submit anything to SAMA.
- It does not define "cryptographic asset", "priority asset", "cryptographic resilience" or "quantum-resistant".

### 1.3 Points of interpretation (others' readings) [S]

- **Procedures vs list.** The obligation in Second is on "the accuracy and comprehensiveness of the procedures" (Arabic: التأكد من دقة وشمولية الإجراءات لحصر وتصنيف كافة الأصول التشفيرية). Quantopsy reads this as: a written method, a first run, coverage measured against the asset register, and a signed list of gaps. postquantum.com reports most bankers treat it as "a complete inventory by 31 Dec". SAMA has not said which reading examiners apply. **Design consequence: the tool must output the method, the coverage and the gaps, not only rows.**
- **"Resilience" in Second/Third is المرونة التشفيرية**, literally cryptographic *flexibility*, while the title uses المتانة (robustness). Two commentators suggest SAMA may mean crypto-agility. Not established. **Design consequence: record agility indicators per asset as well as algorithm strength.**
- **Which standard defines "quantum-resistant"?** Not SAMA. In KSA the National Cybersecurity Authority's National Cryptographic Standards apply; a revised NCS-2:2025 went to public consultation in Dec 2025 and is reported to include ML-KEM and ML-DSA. I could not read the draft, and found no final version. Until it is final, classify against NIST (FIPS 203/204/205, IR 8547) and say so in every report.
- The English translation has no legal effect per the Rulebook; the Arabic governs.

### 1.4 Mapping: requirement → tool output

| Circular wording | What a scanner can fill | What only people can fill | Where it appears |
|---|---|---|---|
| Procedures are accurate and comprehensive | Method used, tool and rule versions, sources that answered, time, hosts unreachable, candidates not confirmed | Sign-off, comparison with the CMDB/asset register | "Procedure and coverage" sheet + report section 1 |
| Identify all cryptographic assets | Certificates, keys, protocols, algorithms found at endpoints, in files, in code CBOMs | HSMs, payment devices, vendor-run systems (manual sheet) | Inventory sheet, CBOM JSON |
| Data, systems, services associated | Hostname, IP, port, service guess, hosting party | System name, service, data handled, owner | Human columns in the inventory sheet |
| Classify by sensitivity | Internet-facing or internal | Data classification, confidentiality lifetime | Human columns |
| Classify by migration priority | Provisional priority from rules (section 7) | Override with reason | Priority column (computed + override) |
| Assess cryptographic resilience of priority assets | Quantum status, harvest-now-decrypt-later exposure, NIST status, agility indicators | Whether the platform can be upgraded | Per-asset fields |
| Constraints, challenges | Legacy protocol evidence, vendor-terminated TLS | Vendor roadmap, change windows | Human columns |
| Dependencies on third parties | CDN/WAF, CA, mail provider, SaaS hosts, DNS provider, SPF includes | Contract owner, vendor PQC roadmap | "Third parties" sheet |
| Fourth: standing governance item | Diff since previous run | Committee minutes | "Changes" sheet (phase 2) |

---

## 2. The owner's mental model, corrected

"Get all subdomains from certificates and validate all assets" is correct for one slice and wrong as a description of the inventory.

1. **It covers public TLS only.** That is where harvest-now-decrypt-later risk is most direct, so it is a good first slice, but it is a small and unmeasurable share of "all cryptographic assets": internal services, databases, code, keystores, HSM/KMS, SSH, VPN, payment hardware and vendors are invisible from outside.
2. **CT alone misses assets.** Hosts behind wildcard certificates, hosts with private-CA certificates, hosts on IPs with no DNS name, and legacy hosts whose certificates predate CT enforcement do not appear. Discovery needs several sources (section 5).
3. **Discovery has to be recursive and scoped.** One certificate lists names on other apex domains; those lead to more. Without scope rules the crawl walks into CDNs and SaaS vendors (section 5.3).
4. **Not every finding is actionable.** Every public site has an RSA or ECDSA certificate because browsers do not accept post-quantum certificates yet (Chrome is pursuing Merkle Tree Certificates instead of PQ X.509 in its root store [V, Cloudflare docs]). Marking those red would mislead. The actionable external finding today is **key exchange**: is a hybrid group such as X25519MLKEM768 negotiated?
5. **The deliverable is a register people edit**, not a scan result. Sensitivity, data, owner and constraints are human inputs. The Excel workbook with scanner columns plus human columns is the product for GRC teams.

---

## 3. Existing tools: reuse, do not rebuild

Licences checked on GitHub today [V] unless marked.

### 3.1 Wrapped inside Hasr (permissive licences)

| Tool | Licence | Used for | Notes |
|---|---|---|---|
| ProjectDiscovery **tlsx** v1.5.0 | MIT (Go) | The TLS probe | JSON has `tls_version`, `cipher`, `key_exchange` (negotiated group, e.g. X25519MLKEM768), chain, JARM; `-tls-groups` restricts offered groups; falls back to ztls/openssl for legacy servers [V in source]. README does not document `key_exchange`; confirm on a known host in the day-1 spike. |
| **subfinder** | MIT (Go) | Passive subdomain sources | No-key sources in source today: crtsh, anubis, rapiddns, waybackarchive, commoncrawl, sitedossier, hudsonrock, thc, scanmalware; optional key: hackertarget, subdomaincenter, crtname [V] |
| **dnsx** | MIT (Go) | A/AAAA/CNAME/NS/MX/TXT/CAA/PTR, wildcard filter, wordlist brute | |
| **httpx** | MIT (Go) | Redirect chain, CSP hosts, CDN flag | |
| **cdncheck** | MIT (Go) | Is this IP a CDN, WAF or cloud range | Scope control |
| **cyclonedx-go** | Apache-2.0 | Write/read CycloneDX with `cryptoProperties` | Supports 1.6 and 1.7 [V in source] |
| **excelize** | BSD-3 | Write/read .xlsx | |
| Public Suffix List | MPL-2.0 (data) | Registrable domain; private-suffix section identifies SaaS tenants | Ship with notice |

### 3.2 Imported, not bundled (user runs them; Hasr merges their output)

| Tool | Licence | Covers | Why not bundled |
|---|---|---|---|
| **cbomkit-theia** | Apache-2.0 (Go) | Directories and container images: certificates, keys, secrets, openssl.cnf, java.security → CycloneDX 1.6 CBOM | Could be bundled later; import first |
| **sonar-cryptography / cbomkit** | Apache-2.0 (Java) | Source code: Java JCA, BouncyCastle, Python pyca/cryptography, Go crypto → CBOM | Needs SonarQube or the cbomkit service |
| **cdxgen** | Apache-2.0 | SBOM/CBOM from projects | |
| **pqcscan** (anvilsecure/pqcutils) | BSD-2 (Rust) | TLS and SSH PQC support, JSON/CSV; also pqcdump for PCAPs | Good cross-check for our TLS results; SSH until we add our own |
| **ssh-audit** | MIT (Python) | SSH kex, host keys | |
| **testssl.sh** | **GPL-2.0** | Deep TLS audit | Copyleft: do not ship in our image |
| **sslyze** | **AGPL-3.0** | Deep TLS audit | Do not ship; PQ support not confirmed [S] |
| **OWASP Amass** | Apache-2.0 (LICENSE file) | Deep recon | Heavy; accept its host list via `--hosts-file` |
| massdns, puredns, Findomain, OneForAll | **GPL-3.0** | DNS brute / recon | Avoid; dnsx covers it |
| Mozilla TLS Observatory | MPL-2.0 | — | Archived 2025; ignore |
| zgrab2 | Apache-2.0 + ISC | App-layer grabs | Not needed with tlsx |

### 3.3 Reference only

- **CycloneDX CBOM**: 1.6 added `cryptographic-asset` components; 1.7 (Oct 2025, ECMA-424 2nd ed.) adds algorithm families and curve enums [S]. **Emit 1.6**, because cbomkit tools read and write 1.6; revisit 1.7 when they move.
- **Cloudflare Radar API** `GET /radar/post_quantum/tls/support?host=` returns `kex`, `kexName`, `pq` and handshake bug flags [V]. No certificate or TLS version. Use as an independent cross-check in tests, not as the scanner.
- **OpenSSL 3.5** has ML-KEM/ML-DSA/SLH-DSA and offers X25519MLKEM768 by default [S]. Not needed: Go's TLS stack inside tlsx negotiates the hybrid natively.
- **Already on GitHub** (search today, not evaluated): PQCensus (264 stars, repository scanner), QuantumSeal, pq-inventory (self-hosted), AC-Scanner (TLS/SSH → CBOM, AGPL), CipherIQ cbom-generator, several small "PQC readiness scanners". The generic space is crowded. What none of them appears to do: map to the SAMA circular, produce an Arabic/English register for GRC, or do scoped recursive external discovery. That is the niche; do not claim "first PQC scanner".

---

## 4. Architecture

One engine, one data model, two places it runs.

```
                       ┌──────────────────────────────────────────────┐
                       │  hasr  (single Go binary, also a Docker image)│
                       │  discover → probe → classify → write outputs  │
                       └───────────────┬──────────────────────────────┘
          runs inside the institution  │  runs on Cloudflare
   ┌───────────────────────────────────┴─────────────────────────────────────┐
   │ CLI: hasr scan bank.com.sa        │ Worker (TypeScript): form, limits,   │
   │ external + internal targets,      │ Turnstile, status, serves files      │
   │ imports CBOMs, merges workbook,   │   └─ Cloudflare Container: the same  │
   │ offline mode, nothing uploaded    │      image, `hasr serve`, external   │
   │                                   │      light profile only              │
   │ outputs in ./hasr-report/         │ D1: scan jobs, opt-out · R2: outputs │
   └───────────────────────────────────┴─────────────────────────────────────┘
        same files either way: inventory.cbom.json · inventory.xlsx · report.html · graph.json
```

### 4.1 Why the TLS probe cannot live in a Worker [V, Cloudflare docs]

- `connect()` from `cloudflare:sockets` returns a `Socket` whose `opened` promise gives only `remoteAddress` and `localAddress`. With `secureTransport: "on"` or `startTls()` **no certificate, cipher, group, ALPN or TLS version is exposed.**
- `node:tls` in Workers lists `connect`, `TLSSocket`, `checkServerIdentity`, `createSecureContext`; `getPeerCertificate`/`getCipher` are not documented as available.
- "Outbound TCP sockets to Cloudflare IP ranges are blocked"; private IPs and port 25 are blocked; 6 simultaneous open connections per invocation on both plans; Free plan has 10 ms CPU and 50 subrequests.
- A raw socket (`secureTransport: "off"`) would let us hand-write a ClientHello and parse the ServerHello. Rejected: it is custom TLS code, it cannot reach Cloudflare-fronted sites at all, and it cannot run the Go tools the owner wants wrapped.

### 4.2 Hosted part: Worker + Container

- **Cloudflare Containers** are GA since 13 Apr 2026, need the Workers Paid plan ($5/month), and with `enableInternet: true` (the default behaviour) "connections on other ports reach the Internet directly" [V]. Instance type `basic` (1/4 vCPU, 1 GiB) is enough.
- Cost [V pricing, my arithmetic]: 25 GiB-hours of memory included per month ≈ 300 five-minute scans on `basic`; beyond that about $0.00075 per scan. Egress is negligible.
- Flow: browser → Worker `POST /api/scan` (Turnstile, rate limit, opt-out check, 24-hour cache hit?) → D1 row → Worker starts one container per scan id and calls `hasr serve` → engine posts progress and final files back to the Worker with a per-job token → Worker stores files in R2 (30-day lifecycle) → browser polls status and renders partial results.
- No Queue in the MVP: one container per job already isolates work. Add Queues when concurrent demand needs back-pressure.
- No accounts in the MVP. A report is reachable only by its unguessable id.
- Deploy with `wrangler deploy` (needs Docker running locally to build the image). Auth is already set; no login step. Route: `hasr.alshehri.dev`.
- **[?] Day-1 spikes before anything else is built:** (1) from a container: raw TCP 443 to ordinary hosts, to Cloudflare-fronted hosts, and UDP/TCP 53 for dnsx (fall back to DoH if blocked); (2) where container egress lands and whether Saudi bank sites answer from there; (3) `tlsx -json` shows `key_exchange` = X25519MLKEM768 on pq.cloudflareresearch.com and a classical group on a known non-PQ host, agreeing with pqcscan and the Radar API; (4) tlsx, subfinder, dnsx, httpx link into one Go binary without dependency conflicts (else run them as pinned subprocesses inside the image).
- Fallback if spike 1 or 2 fails: the same Docker image on a small VM behind the same Worker. Nothing else changes.

### 4.3 CLI / agent inside the institution

- The same binary. No telemetry, no upload command, no network calls except to the targets and (unless `--offline`) the passive sources.
- Scans external seeds, internal target lists (`--targets hosts.txt`, CIDR + ports), imports CBOM JSON from other scanners, and merges with the previous workbook so human-entered columns survive a rescan.
- The hosted site never accepts an uploaded inventory. Banks will not upload internal data, and we should not hold it.

### 4.4 One data model

- Canonical file: **CycloneDX 1.6 CBOM JSON**. Endpoints as `services`; certificates, keys, protocols and algorithms as `cryptographic-asset` components; `dependencies` link endpoint → protocol → algorithms/certificate. Hasr-specific fields go in `properties` under a `hasr:` namespace (quantum status, HNDL exposure, priority, scope state, discovered-via, evidence time, plus the human fields).
- `graph.json`: discovery nodes and edges (section 5.4).
- The workbook and the report are views generated from those two files; `hasr report --from inventory.cbom.json` regenerates them offline.
- Stable asset id = hash of (asset type, location, public-key fingerprint or algorithm), so rescans and merges line up.

### 4.5 Outputs

| File | Reader | Content |
|---|---|---|
| `inventory.xlsx` | GRC, risk, auditors | Sheets: Inventory (scanner + human columns, dropdowns), Third parties, Candidates to confirm, Manual assets (template for HSM, payment, vendor items), Procedure and coverage, Known gaps. Headers Arabic + English. CSV export of each sheet. |
| `report.html` | CISO, committee | Single self-contained file, Arabic (RTL) / English toggle, print-to-PDF via the browser. Sections follow the mapping in 1.4. Front page states what was and was not covered. |
| `inventory.cbom.json` | Tools, vendors | CycloneDX 1.6. |
| `graph.json` (+ `hasr graph --format dot`) | Analysts | Which asset led to which. |

Inventory row fields. Scanner-filled: id · asset type · location (host:port, path, repo:file:line) · environment (external/internal) · algorithm and parameter · function (key exchange, signature, encryption, hash) · protocol and version · certificate subject/issuer/expiry/serial · key fingerprint · quantum status · HNDL exposure · NIST IR 8547 status · suggested replacement · classical weaknesses · agility indicators · third party involved · discovered via · evidence and timestamp · confidence. Human-filled: system/service · data handled · data classification · confidentiality lifetime (years) · business owner · technical owner · sensitivity · priority override · constraints · vendor dependency and vendor roadmap · planned action · target date · status.

---

## 5. Discovery: a bounded, scoped graph crawl

### 5.1 The loop

```
seeds (apex domains; optional: legal name, ASN/CIDR, hosts file)
  │
  ├─1 passive names per in-scope apex ─ subfinder sources + certificate records from CT
  ├─2 DNS ─ A/AAAA, CNAME chain, and per apex NS, MX, TXT/SPF, CAA
  ├─3 label each host ─ CDN/WAF/cloud (cdncheck), SaaS tenant (PSL private suffix), IP → ASN
  ├─4 probe in-scope hosts ─ one TLS handshake (tlsx) → version, cipher, group, chain
  ├─5 HTTP GET / on in-scope hosts ─ redirect chain, CSP hosts (httpx)
  └─6 expand ─ every new name from SANs, CNAME targets, redirects, CSP, MX, SPF, NS, PTR:
        under a confirmed apex ........ → queue host, depth+1
        new apex, strong ownership .... → accept apex, go to 1, depth+1
        new apex, weaker evidence ..... → "candidate to confirm" (recorded, NOT probed)
        CDN / SaaS / mail / CA / DNS .. → "third party" (recorded as a dependency, NOT probed)
stop when: nothing new · depth limit · host limit · apex limit · time budget
```

Step 1 needs certificate *records*, not only names: Subject O, SANs, issuer, validity, including expired certificates. subfinder returns names only, so Hasr has one small CT client (crt.sh JSON, Cert Spotter issuances) alongside it. crt.sh also searches by organisation (`?O=`), which finds other apexes with OV/EV certificates issued to the same legal entity.

### 5.2 Sources

"Where" = W Worker, C hosted container, L CLI. Terms marked **flag** restrict commercial or automated use or are unknown; those are off in the hosted service.

| Source | Finds | Key | Limits / reliability | Terms | Where |
|---|---|---|---|---|---|
| crt.sh | Names, certificates, expired certificates, org search | No | Sectigo staff (2023): 5 requests/min per IP on the web port; 502s common; no SLA [S] | No published terms found | C, L (cached 24 h) |
| Cert Spotter API | Certificates per domain, paginated | Unauthenticated allowed for "personal or evaluation purposes"; production needs an account key [V] | Numeric limits unpublished; reliable | **flag**: hosted service needs an account | C (with key), L |
| Wayback CDX, Common Crawl index | Hostnames seen in old URLs (legacy hosts) | No | Wayback limit unpublished, clients use 24–60/min [S]; both slow at times | Not checked [?] | C, L (via subfinder) |
| Anubis, THC, hudsonrock, scanmalware, subdomaincenter | Names | No | Community services, no SLA | Not checked [?] | L by default; C after review |
| RapidDNS, sitedossier | Names | No | HTML scraping | **flag**: scraping, terms unknown | L only, opt-in |
| HackerTarget | Names, reverse IP | Optional | Free daily quota small; exact figure not verified [?] | Not checked [?] | L |
| AlienVault OTX passive DNS | Names **and historical IPs with first/last seen** | Free account key | Limits undocumented; slow (20–60 s) [S] | Not checked [?] | L (user key); C later |
| urlscan.io | Names, IPs from past scans | Free key | Published per-plan limits | OK with key | L (user key) |
| SecurityTrails, VirusTotal, Shodan, Censys, Chaos, DNSDumpster, GitHub search | Names, history, hosts by org/cert | Required | Varies | **flag**: several free tiers are non-commercial [M] | L only, user's own keys |
| Shodan InternetDB | Open ports and hostnames per IP, weekly | No | Unpublished | **flag**: "free for non-commercial use" [V] | L only, opt-in |
| RIPEstat Data API | Org name → ASNs, announced prefixes, reverse DNS, whois | No | No hard cap; register above 1000/day; 8 concurrent per IP; send `sourceapp` [V] | RIPE pages disagree on commercial use [S]; fine for a free tool, ask RIPE if that changes | C, L |
| Team Cymru IP→ASN (DNS) | ASN and prefix for an IP | No | Reliable | Not checked [?] | C, L |
| bgp.he.net | — | — | No API | **flag**: do not scrape | Not used |
| asnmap (ProjectDiscovery) | ASN ranges | Needs a ProjectDiscovery cloud key [V] | | | Not used; RIPEstat covers it |
| RDAP / WHOIS | Registrant organisation, name servers | No | Registry limits; .sa RDAP availability not checked [?] | | C, L |
| DNS itself | CNAME, MX, NS, TXT/SPF, CAA, PTR; DKIM and DNSSEC keys (phase 2) | No | Reliable | | C, L |
| TLS handshake, HTTP GET / | SANs, organisation, redirects, CSP | No | | | C, L |
| Wordlist + permutations (dnsx, alterx) | Unlisted names | No | Small list (1–5k), wildcard filter | Polite: queries go through resolvers | L opt-in; C only for verified domains |
| JARM (tlsx) | Clusters of identical TLS stacks | No | Costs 10 extra handshakes per host | | L opt-in; never default |

Clustering without extra traffic: hosts sharing a certificate fingerprint or public-key fingerprint are one key in many places. Use that by default; JARM stays optional.

**Legacy hosts and old IPs** (the most valuable finds for quantum risk: old servers mean RSA key exchange and old TLS):
- Names from expired CT certificates, Wayback and Common Crawl that still resolve → probe as normal.
- Names that no longer resolve → listed as "retired? please confirm decommissioned".
- Historical IPs (OTX, urlscan, SecurityTrails with key): **probe an old IP only if it sits inside a prefix confirmed as the institution's own**, sending the old hostname as SNI. Cloud and hosting IPs get reassigned; an old IP outside owned ranges is a candidate, never probed.
- Owned ranges (RIPEstat by legal name → ASN → prefixes, plus RIPE inetnum objects): PTR sweep with dnsx, then a 443 sweep with tlsx to read certificate names on unnamed IPs. A range sweep is CLI-only, or hosted only after domain verification.

### 5.3 Scope control

Every node has one state: `in-scope`, `candidate`, `third-party`, `excluded`.

**Always in scope:** hosts under a seed apex or a user-confirmed apex.

**A new apex is accepted automatically only on a strong signal:**
1. OV/EV certificate whose Subject O, normalised, equals the Subject O on a seed-apex certificate or the legal name the user supplied (O is validated by the CA; DV certificates have none).
2. Its authoritative name servers are hosts under an already confirmed apex.
3. RDAP registrant organisation equals the seed's.
4. Its addresses fall inside a prefix confirmed as the institution's own (phase 2).

**Candidate (shown with evidence, ranked, not probed):** HTTP redirect to or from an in-scope host; small private certificate shared with in-scope names but no organisation; same name-server provider; referenced only in CSP or a link; anything more than the depth limit from a seed. The user ticks candidates and rescans (CLI: `--scope apexes.txt` or interactive; hosted: tick and rescan, rate-limited).

**Third party (recorded as a dependency, never probed or expanded):**
- Host under a Public Suffix List private suffix (e.g. `*.zendesk.com`, `*.azurewebsites.net`, `*.cloudfront.net`): a tenant on someone else's platform.
- MX targets, SPF includes, NS hosts, CNAME targets outside confirmed apexes.

**Shared-certificate rule (stops the CDN wander):** never expand SANs from a certificate when any of these holds: the serving IP is a CDN/WAF range and the certificate's organisation is not the institution's; the SAN list spans more than three registrable domains with no matching organisation; subject or issuer matches a known multi-tenant pattern (maintained list: Cloudflare, Akamai, Imperva/Incapsula, Fastly, CloudFront, Azure Front Door). The in-scope host itself is still probed: its CDN edge is the institution's contracted service, and the CDN is logged as the terminating third party.

**Limits and politeness (defaults):**

| | Hosted | CLI |
|---|---|---|
| Depth from seed | 2 | 3 (configurable) |
| Hosts probed | 300 | 5,000 |
| Apexes | 10 | 50 |
| Time budget | 5 min | none |
| Ports | 443 | 443 + user list |
| Handshakes per host:port | 1, plus 1 restricted to the hybrid group when the first negotiated a classical one | same; version/cipher enumeration opt-in |
| Concurrent connections per IP | 2 | 2 (configurable) |
| HTTP | one GET / per host | same |
| Passive sources | once per apex, cached 24 h | once per run |
| Identification | User-Agent with tool name and an about/opt-out URL | same, configurable |

Hosted default for auto-accept: signals 1 and 2 only. `--strict` (confirm every new apex) is available in both.

### 5.4 The crawl graph in the report

- `graph.json`: nodes `{id, type: apex|host|ip|certificate|organisation|prefix|vendor, state, depth}` and edges `{from, to, via: ct|san|cname|redirect|csp|mx|spf|ns|ptr|a|historical-dns|wordlist, evidence, time}`.
- Every inventory row has a "discovered via" path, e.g. `bank.com.sa → CT → pay.bank.com.sa → certificate SAN → bank-online.sa (accepted: same organisation)`.
- MVP report: a collapsible tree (the crawl's spanning tree, native HTML `<details>`), with other routes to the same node listed as "also seen via", and the candidates table showing the evidence for each.
- Phase 2: interactive graph view (Cytoscape.js, MIT). `hasr graph --format dot` covers people who want a picture before then.

---

## 6. The internal half (CLI only)

| Area | How | Phase |
|---|---|---|
| Internal TLS endpoints | `--targets` list or CIDR + ports; same probe | MVP |
| Things no scanner sees: HSMs and payment HSMs, ATMs/POS, SWIFT, mada/SARIE links, core banking, database and disk encryption, backups, VPN, Wi-Fi, S/MIME, code signing, SaaS | "Manual assets" sheet with dropdowns; rows merge into the CBOM | MVP (template) |
| SSH | Read the server's key-exchange list and host-key types (sent in clear at connect); or import pqcscan / ssh-audit JSON | 2 |
| Mail and other STARTTLS services, DKIM keys, DNSSEC algorithms | DNS lookups + STARTTLS probe | 2 |
| Files, keystores, container images, openssl.cnf, java.security | Import cbomkit-theia CBOM | 2 |
| Source code | Import sonar-cryptography / cbomkit / cdxgen CBOM | 2 |
| Windows certificate stores, AD CS | Import a `certutil` export (documented recipe) | 3 |
| Cloud KMS / certificate managers (AWS, Azure, GCP, Oracle) | Read-only list APIs | 3 |
| Real traffic on the internal network | Import Zeek `ssl.log` or pqcdump output | 3 |
| Vendors | Questionnaire template; answers recorded per third party | 2 |

Rule: Hasr writes scanners only for the network probes. For files and code it merges CBOMs that established tools already produce.

---

## 7. Classification rules

Kept in one versioned data file (`rules.yaml`) with a source and date on every rule, printed in each report.

### 7.1 Quantum status

| Found | Status | Harvest-now-decrypt-later | Note |
|---|---|---|---|
| Key exchange: RSA key transport, finite-field DH, ECDH (X25519, P-256/384/521) | Quantum-vulnerable | **Yes**: traffic recorded today can be decrypted later | Top priority where data must stay confidential for years |
| Key exchange: X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 | Post-quantum hybrid | Protected | Codepoints 0x11EC / 0x11EB / 0x11ED [M: check IANA when writing the file] |
| Key exchange: ML-KEM alone | Post-quantum | Protected | |
| Key exchange: X25519Kyber768Draft00 (0x6399) | Pre-standard hybrid | Protected | Flag: move to the standard group |
| Signatures and certificates: RSA, ECDSA, EdDSA, DSA | Quantum-vulnerable | No: a signature cannot be forged retroactively | Priority depends on lifetime: public TLS leaf certificates are short-lived and have no PQ option yet → "track, no action available"; private CA roots, code signing, firmware, document signing → high |
| Signatures: ML-DSA (FIPS 204), SLH-DSA (FIPS 205), LMS/XMSS (SP 800-208) | Post-quantum | — | |
| Symmetric: AES-128/192/256, ChaCha20 | Not quantum-vulnerable | — | NIST: approved symmetric primitives with ≥128-bit classical strength are believed to meet at least Category 1 [V]. Note that some regimes (e.g. CNSA 2.0) want AES-256 [M] |
| SSH kex: mlkem768x25519-sha256, sntrup761x25519-sha512 | Post-quantum hybrid | Protected | OpenSSH versions [M] |
| SSH kex: curve25519, ecdh-*, diffie-hellman-* | Quantum-vulnerable | Yes | |

Separate column, **classical weakness** (not a quantum issue, but a sign of an unmaintained system): SSLv3/TLS 1.0/1.1, RSA below 2048, SHA-1 or MD5 signatures, 3DES/RC4/export ciphers, expired or self-signed certificates.

### 7.2 Dates (NIST IR 8547 final, 27 Oct 2026) [V, read from the PDF]

- All approved quantum-vulnerable signatures (ECDSA, EdDSA, RSA) and key establishment (finite-field and elliptic-curve DH/MQV, RSA): **deprecated after 2030, disallowed after 2035**, at every approved strength. (The 2024 draft kept ≥128-bit strengths until 2035 with no deprecation step [S].)
- 112-bit symmetric standards are disallowed in 2030.
- Approved replacements: ML-KEM (FIPS 203; ML-KEM-768 recommended default), ML-DSA (FIPS 204), SLH-DSA (FIPS 205), LMS/XMSS; HQC selected, standard pending.
- A hybrid key establishment is acceptable when at least one input is from an approved scheme.
- US federal high-value systems: post-quantum key establishment by 31 Dec 2030 (OMB M-26-15).
- These are NIST dates. They do not bind Saudi institutions; the report says so and names NCA NCS as the national reference.

### 7.3 Provisional migration priority

A rule table, not a weighted score, so a reviewer can see why:

| Priority | Rule |
|---|---|
| P1 | Quantum-vulnerable **key exchange** on a system the institution marks as carrying long-lived confidential data; or any long-lived signing root (private CA, code/firmware/document signing) |
| P2 | Quantum-vulnerable key exchange, internet-facing, sensitivity not yet entered (shown as "needs sensitivity input"); or TLS below 1.3 (cannot negotiate a hybrid group at all) |
| P3 | Quantum-vulnerable key exchange, internal, low sensitivity; vendor-terminated TLS waiting on the vendor |
| P4 | Short-lived public certificates; symmetric and hash items with no finding |

Background shown in the report: if (years the data must stay secret) + (years to migrate) exceeds (years until a capable quantum computer), the asset is already late (Mosca).

### 7.4 Crypto-agility

MVP reports **indicators, not a single number**: TLS 1.3 available; hybrid group offered; legacy protocol still accepted; certificate looks automated (ACME issuer or ≤90-day validity); same key on many hosts; TLS terminated by a third party; hard-coded algorithms (from imported code CBOMs). A grade A–D derived from published rules can follow in phase 2, labelled as a heuristic. An invented score on day one would not survive an auditor's first question.

---

## 8. Ethics and legal

- **What the hosted scanner does to a domain the user may not own:** queries public datasets, resolves DNS, makes one or two ordinary TLS handshakes on 443 and one GET / per in-scope host. No port scan, no vulnerability test, no login attempt, no brute force. This is what a browser or a search crawler does.
- **Still do:** Turnstile; per-IP and per-domain rate limits; 24-hour result cache; the caps in 5.3; an opt-out list honoured before any probe; no public list, search or ranking of scanned domains; report links unguessable and expiring in 30 days; `noindex`.
- **Deeper profile** (other ports, cipher enumeration, JARM, wordlist, range sweeps): only from the CLI run by the asset owner, or hosted after a DNS TXT proof (`_hasr-verify.<apex>`), phase 2.
- **Internal data never leaves.** No upload feature, no telemetry, `--offline`. Stated on the first screen of the README.
- **Passive lookups tell third parties which domain is being researched.** Documented; `--no-passive` turns them off.
- **An external inventory of a bank's weak hosts is sensitive** even though every input is public. Do not publish named results. Anything alarming found on someone else's domain goes to that institution's security contact, not to LinkedIn.
- **[?] Legal read before launch.** Saudi Anti-Cyber Crime Law (Royal Decree M/17) criminalises unauthorised access [M]; a TLS handshake is not access, but this is not legal advice, and publishing statements about named Saudi institutions carries its own risk. Get a short opinion on (a) the hosted light scan of unverified domains, (b) any aggregate statistics.
- Not affiliated with SAMA; no SAMA logo; never the word "compliant".

---

## 9. Setup story

- **Website:** open `hasr.alshehri.dev`, type `bank.com.sa`, pass the Turnstile check. First rows appear in about a minute; the full crawl stops at five. Download the workbook, the CBOM and the report.
- **Inside the institution** (Windows, Linux, macOS; signed binaries with checksums on GitHub Releases):
  ```
  hasr scan bank.com.sa                          # external, same as the website, no caps
  hasr scan --targets internal-hosts.txt --offline --previous hasr-report/inventory.xlsx
  docker run --rm -v "$PWD/out:/out" ghcr.io/<owner>/hasr scan bank.com.sa
  ```
- One folder out: `hasr-report/` with the four files in 4.5.
- Releases carry an SBOM and build provenance; bank security teams ask.

---

## 10. Scope: MVP and later

Today is 5 Dec 2026; the Q4 item is due 31 Dec. The MVP is only useful for that date if it is public by mid-December. It remains useful afterwards for the 31 Mar 2027 risk assessment and for periodic committee reporting.

### 10.1 MVP (about 10 working days)

The smallest thing a bank security team would run and forward: **an external cryptographic exposure register, found by scoped recursive discovery, delivered as an Arabic/English workbook they can complete, with an honest coverage statement.**

In:
- Crawl loop of 5.1 with: subfinder no-key sources, CT certificate client (crt.sh, Cert Spotter), dnsx (A/AAAA/CNAME/NS/MX/TXT/CAA), cdncheck + PSL labelling, tlsx probe, httpx GET / (redirects, CSP).
- Scope engine: signals 1 and 2, shared-certificate rule, candidates, third parties, limits.
- Classification from `rules.yaml` (7.1–7.3) and agility indicators.
- Outputs: workbook (all six sheets), CBOM 1.6, `report.html` AR/EN with the discovery tree, `graph.json`.
- `--targets` for internal TLS endpoints; `--offline`; `--previous` to keep human columns.
- Hosted: Worker + Container, Turnstile, limits, cache, opt-out, R2/D1.
- Docs: SAMA mapping (1.4), methodology, limits, sources and their terms.
- One runnable check per piece of logic: golden-file test for classification, and a scope test with a recorded multi-tenant CDN certificate that must yield zero new in-scope apexes.

Day plan: 1 spikes (4.2) · 2–3 crawl loop and DNS/CT · 4 probe and certificate parsing · 5 scope engine and tests · 6 classification and CBOM · 7 workbook and merge · 8 report AR/EN · 9 Worker, container, limits · 10 test on own domains, docs, release.

Out of the MVP, deliberately: accounts, PDF generation (browser print covers it), Queues, interactive graph, any scoring number, uploads.

### 10.2 Phase 2 (weeks 3–6)

Owned-range discovery (RIPEstat, PTR, 443 sweep) and historical DNS/old IPs; wordlist and permutations; DNS TXT verification unlocking the deeper hosted profile; SSH; STARTTLS, DKIM, DNSSEC; import of cbomkit-theia / sonar-cryptography / pqcscan output; vendor questionnaire; "changes since last run" sheet; interactive graph; agility grade; registrant (RDAP) signal.

### 10.3 Phase 3

Cloud KMS/certificate inventories; Windows stores and AD CS; Zeek/PCAP import; scheduled rescans; NCA NCS-2 rule set once the revision is final; CycloneDX 1.7.

---

## 11. Repo, language, licence, name

### 11.1 Language

- **Engine in Go.** Every tool the owner wants wrapped (tlsx, subfinder, dnsx, httpx, cdncheck) is a Go library under MIT; cbomkit-theia, cyclonedx-go and excelize are Go; the result is one static binary for Windows, Linux and macOS with nothing to install, which is what a bank jump host needs. Go's TLS stack negotiates X25519MLKEM768 itself.
- **Worker in TypeScript**, kept thin: it never parses TLS or classifies anything.
- Trade-off: the owner works in Python and TypeScript. Alternative: a Python orchestrator that runs the same tools as subprocesses inside the Docker image. Same results, but Docker becomes mandatory and the single-binary story is lost. Recommendation: Go.

### 11.2 Layout

```
hasr/
  cmd/hasr/              scan · serve · report · graph · version
  internal/discover/     crawl loop, CT client, source wrappers, scope rules
  internal/probe/        tlsx wrapper, certificate parsing
  internal/classify/     rule evaluator
  internal/model/        inventory types, stable ids, CycloneDX mapping
  internal/output/       cbom, xlsx (+merge), html
  rules/rules.yaml       algorithm table with sources and dates
  i18n/en.json ar.json   every user-facing string
  web/                   Cloudflare Worker: src/, wrangler.jsonc, schema.sql, public/
  Dockerfile             the engine image (Cloudflare Container and banks use the same one)
  docs/                  sama-mapping · methodology · limits · sources   (AR + EN)
  testdata/              recorded certificates and handshakes, golden outputs
  README.md README.ar.md LICENSE NOTICE SECURITY.md
  .github/workflows/     test · release (binaries, image, checksums, SBOM, provenance)
```

### 11.3 Licence

**Apache-2.0.** Patent grant, accepted by bank legal teams, same as CycloneDX and cbomkit, compatible with every bundled dependency (MIT, BSD, Apache; PSL data under MPL-2.0 with notice). Keep GPL/AGPL tools (testssl.sh, sslyze, massdns, puredns) out of the binary and the image; users may run them and import results.

### 11.4 Name

Checked today on npm, PyPI and GitHub repository search [V]:

| Name | Meaning | npm | PyPI | GitHub repos with the name |
|---|---|---|---|---|
| **hasr** | حصر, the circular's word for inventory | free | **taken** | a few small unrelated repos |
| qhasr | "quantum" + hasr | free | free | none |
| cryptohasr | | free | free | none |
| muruna | المرونة, the circular's word in "cryptographic resilience" | free | free | 15 small |
| matana | المتانة, "resilience" in the title | free | free | 255 |
| sijill | سجل, register | free | free | 34 |

Recommendation: **Hasr**, repo `<owner>/hasr`, binary `hasr`, site `hasr.alshehri.dev`. The PyPI collision does not matter for a Go binary; if a pip wrapper is ever wanted, use `qhasr`. Avoid "census" names: PQCensus already exists.

---

## 12. Risks and honest limits

1. **False confidence.** An external scan sees public TLS endpoints and nothing else. A clean external report says nothing about internal systems, code, HSMs or vendors. Mitigation: the front page of every report lists what was not examined; the output is titled "external cryptographic exposure (partial inventory)"; there is no pass/fail verdict anywhere.
2. **Regulatory reading.** The circular gives no template. The mapping in 1.4 is our reading of a translated text; an examiner may expect something else. Say so in the docs.
3. **Scope mistakes, both directions.** Wrongly in scope: probing a third party and blaming the bank for a vendor's configuration. Wrongly out: missing a real asset. Mitigation: auto-accept only on strong signals, show evidence for every decision, keep candidates visible.
4. **Vantage point.** The hosted scan runs from Cloudflare's network. Geo-blocking, WAF rules and regional load balancing can hide or change results; unreachable does not mean absent. A CDN-fronted host shows the CDN's edge, not the origin behind it. The CLI run from inside KSA is the authoritative view.
5. **PQ detection is one observation.** One handshake to one address at one time. Mixed back-ends behind a load balancer, or a server that supports the hybrid group but did not choose it, can differ. The second restricted handshake and `--scan-all-ips` reduce this; the report shows time and address per observation.
6. **Free sources are fragile.** crt.sh returns 502s; terms and limits change. The coverage sheet lists which sources answered in this run so a thin result is visible as thin.
7. **Unverified platform assumptions.** Container egress behaviour and location, and linking the ProjectDiscovery libraries into one binary, are untested. Day 1 exists for this; the VM fallback costs a few dollars a month.
8. **Standards move.** IR 8547 changed between draft and final; NCA's revision is pending. Rules are data with dates, not code.
9. **Misuse.** The hosted page is a recon tool pointed at banks. It reveals only what CT and a handshake reveal, is capped and rate-limited, and has no deep profile without proof of ownership.
10. **Timing and competition.** Three weeks before the deadline, larger banks already have vendors. Realistic users: smaller finance and payment companies with no budget, and teams wanting a free second opinion.

---

## 13. Presenting it on LinkedIn truthfully

Say:
- "An open-source tool that helps SAMA-regulated institutions start the cryptographic inventory in Circular 482021280: it finds your public-facing hosts, records the cryptography each one uses, flags key exchange exposed to harvest-now-decrypt-later, and produces an Arabic/English register your GRC team completes."
- "Built on established open-source scanners (ProjectDiscovery tlsx/subfinder/dnsx, CycloneDX CBOM); my work is the discovery scoping, the mapping to the circular and the register."
- "The external view is a starting slice. The CLI runs inside your network; nothing is uploaded."
- Link the limits page next to the demo.

Do not say: "SAMA-compliant", "quantum-safe", "complete inventory", "first", or anything implying SAMA endorsement. Do not name an institution or post a screenshot of its results.

Demo material: the owner's own domains plus public test hosts (e.g. pq.cloudflareresearch.com). Aggregate figures such as "N% of Saudi financial sites negotiate a hybrid key exchange" only after the legal read in section 8, anonymised, with method and date.

---

## 14. Decisions for the owner

1. **Engine language:** Go (recommended) or Python orchestrator around the same tools.
2. **Hosting:** Workers Paid with Containers (about $5/month plus cents) confirmed? VM fallback acceptable if the spike fails?
3. **Name and URL:** Hasr / `hasr.alshehri.dev`?
4. **Auto-accept policy on the hosted site:** strong signals accepted automatically (recommended), or every new apex confirmed by the user.
5. **Legal read** before public launch, and the rule on aggregate statistics.
6. **Keyed sources for the hosted service:** create a Cert Spotter account (their terms require it for production use); optionally free OTX and urlscan keys.
7. **Audience wording:** banks, finance companies, payment companies, credit bureaus. Insurers are outside the circular.
8. **Arabic from day one** in the report and workbook (recommended), or English first.

---

## 15. Sources

Primary, read today:
- SAMA Rulebook, circular (English translation): https://rulebook.sama.gov.sa/en/enhancement-operational-resilience-address-quantum-computing-risks
- SAMA Rulebook, circular (Arabic): https://rulebook.sama.gov.sa/ar/رفع-مستوى-المتانة-التشغيلية-لمواجهة-مخاطر-الحوسبة-الكمية
- Signed Arabic original with distribution list (PDF): https://rulebook.sama.gov.sa/sites/default/files/en_net_file_store/SAMA_EN_11109_VER1.pdf
- NIST IR 8547 final (Oct 2026): https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf · https://csrc.nist.gov/pubs/ir/8547/final
- Cloudflare Workers TCP sockets: https://developers.cloudflare.com/workers/runtime-apis/tcp-sockets/
- Cloudflare Workers node:tls: https://developers.cloudflare.com/workers/runtime-apis/nodejs/tls/
- Cloudflare Workers limits: https://developers.cloudflare.com/workers/platform/limits/
- Cloudflare Containers: https://developers.cloudflare.com/containers/ · limits https://developers.cloudflare.com/containers/platform-details/limits/ · pricing https://developers.cloudflare.com/containers/pricing/ · outbound traffic https://developers.cloudflare.com/containers/platform-details/outbound-traffic/ · GA note https://developers.cloudflare.com/changelog/post/2026-04-13-containers-sandbox-ga/
- Cloudflare Radar PQ TLS support API: https://developers.cloudflare.com/api/resources/radar/subresources/post_quantum/subresources/tls/methods/support
- Cloudflare PQC support (certificates, Merkle Tree Certificates): https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-support/
- Cloudflare Radar CT (aggregate only): https://developers.cloudflare.com/changelog/post/2025-08-04-radar-ct-insights/
- Cert Spotter API: https://sslmate.com/help/reference/ct_search_api_v1
- RIPEstat Data API: https://stat.ripe.net/docs/02.data-api/ · terms https://www.ripe.net/about-us/legal/ripestat-service-terms-and-conditions/
- Shodan InternetDB: https://internetdb.shodan.io/
- Repositories (licence and features): https://github.com/projectdiscovery/tlsx · https://github.com/projectdiscovery/subfinder · https://github.com/projectdiscovery/dnsx · https://github.com/projectdiscovery/httpx · https://github.com/projectdiscovery/cdncheck · https://github.com/projectdiscovery/asnmap · https://github.com/anvilsecure/pqcutils · https://github.com/cbomkit/cbomkit · https://github.com/cbomkit/cbomkit-theia · https://github.com/cbomkit/sonar-cryptography · https://github.com/cdxgen/cdxgen · https://github.com/CycloneDX/cyclonedx-go · https://github.com/qax-os/excelize · https://github.com/testssl/testssl.sh · https://github.com/nabla-c0d3/sslyze · https://github.com/jtesta/ssh-audit · https://github.com/owasp-amass/amass · https://github.com/zmap/zgrab2 · https://github.com/mozilla/tls-observatory

Secondary (vendor or community; each has a commercial interest or no authority):
- https://postquantum.com/security-pqc/sama-quantum-circular-inventory/
- https://www.quantopsy.com/blog/reading-sama-quantum-circular-closely
- https://www.wultra.com/blog/saudi-central-bank-sets-quantum-readiness-deadlines-for-financial-institutions
- https://www.keyfactor.com/blog/what-banks-in-saudi-arabia-are-already-doing-about-quantum-risk/ (says SAMA regulates insurers; the distribution list does not include them)
- https://postquantum.com/security-pqc/nist-ir-8547-final/ (draft vs final comparison)
- NCA National Cryptographic Standards page: https://nca.gov.sa/en/pages/ncs.html · consultation tracker: https://digitalpolicyalert.org/event/36913-national-cybersecurity-authority-opened-public-consultation-on-updates-to-the-national-cryptography-standards-ncs-22025
- crt.sh limits (Sectigo staff, crt.sh group): https://groups.google.com/g/crtsh/c/QXQFoy331pE
- CycloneDX 1.7: https://cyclonedx.org/news/cyclonedx-v1.7-released · CBOM guide: https://cyclonedx.org/guides/OWASP_CycloneDX-Authoritative-Guide-to-CBOM-en.pdf
- pqcscan announcement: https://www.helpnetsecurity.com/2025/07/14/pqcscan-open-source-post-quantum-cryptography-scanner/

Not verified, stated from memory or unknown (re-check before relying on them): TLS group codepoints; OpenSSH version in which each hybrid kex became default; CNSA 2.0 AES-256 requirement; non-commercial clauses of VirusTotal and Censys free tiers; HackerTarget free quota; terms of Wayback, Common Crawl, OTX, Team Cymru, Anubis and similar; .sa RDAP; Saudi Anti-Cyber Crime Law wording; content of the NCA NCS-2:2025 draft; Cloudflare Container egress addresses and locations.
