# Hasr (حصر)

Hasr finds an institution's internet-facing hosts and records the cryptography each one negotiates: TLS version, cipher, key-exchange group (including hybrid post-quantum groups such as `X25519MLKEM768`), certificate keys and expiry. It writes the result as a workbook your team can keep, a CycloneDX 1.6 CBOM, JSON, and a bilingual (Arabic/English) report.

It was written to help institutions start the cryptographic inventory asked for in SAMA circular 482021280 on quantum risk. It is not affiliated with SAMA, and its output is not a statement of compliance. It covers what can be seen from the network; it is a starting point, not a complete inventory.

Try the external scan at **https://hasr.alshehri.dev**, or run it yourself.

## Run it

```sh
docker run --rm -v "$PWD/out:/out" ghcr.io/mohaxad/hasr scan example.com --out /out
```

or with Go 1.27+:

```sh
go install github.com/mohaxad/hasr/cmd/hasr@latest
hasr scan example.com
```

Inside your own network, add the hosts and ranges you own:

```sh
hasr scan bank.example --org "Example Bank" --cidr 203.0.113.0/24 --targets internal.txt --previous last/inventory.xlsx
```

`hasr scan -h` lists every flag. `--offline` uses only DNS and the targets themselves.

## What it does

1. **Discovers** names from the seeds: certificate transparency (crt.sh, Cert Spotter), passive DNS sources, DNS, certificate SANs and HTTP redirects, crawling recursively within scope.
2. **Decides scope.** A new domain is accepted only on strong evidence (the certificate's organisation, your own name servers); anything weaker is listed as a candidate for you to confirm. CDNs and SaaS providers are recorded as third parties and never probed.
3. **Probes** each host with one TLS handshake per port, plus one more offering only a hybrid post-quantum group if the first was classical.
4. **Classifies** each algorithm against `rules/rules.yaml` (NIST FIPS 203/204/205, IR 8547) for quantum exposure, harvest-now-decrypt-later risk and a provisional migration priority.
5. **Writes** `report.html`, `inventory.xlsx`, `inventory.cbom.json`, `inventory.json` and `graph.json`. Pass `--previous` with the last workbook to keep your team's notes.

It never scans ports beyond those you list, tests vulnerabilities or attempts logins. The hosted site is limited further: external hosts only, port 443, at most 300 hosts and five minutes per scan, and it refuses private and internal addresses. Owners can opt a domain out at https://hasr.alshehri.dev/opt-out.

## Layout

`cmd/hasr` CLI and server · `internal/discover` crawl and scope · `internal/probe` TLS · `internal/classify` rules · `internal/output` report, workbook, CBOM · `web/` the hosted site (Cloudflare Worker and Container) · `docs/plans/PLAN.md` design.

## Licence

Apache-2.0. See `LICENSE` and `NOTICE`.
