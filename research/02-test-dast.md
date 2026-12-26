# Saber research 02: TEST phase (DAST, API, fuzzing, network, TLS, recon, mobile, IAST)

Checked 2026-12-26 against GitHub repos, release feeds, raw source and docs, and registry APIs. **No tool was executed**; commands come from docs/source and need a smoke test each. "unverified" marks what I did not confirm. License notes are not legal advice.

Legend: **A** = active/intrusive (written authorization required), **P** = passive / no traffic to target, **L** = light active (normal-looking requests, still needs scope).

## 0. Read first: license traps for an orchestrator

| Tool | Problem |
|---|---|
| **sqlmap** | GPL-2.0+ with clarifications: says an app that "executes sqlmap and parses the results" is a derived work. Sells commercial licenses. Keep as optional, user-installed plugin, or get legal sign-off. |
| **Nmap** | NPSL 0.95 (not OSI-approved). Same style clause: software "designed specifically to execute [Nmap] and parse the results" is derivative. It also says vendors are not bound where fair use applies, e.g. running a user-installed copy. Do not bundle/redistribute without Nmap OEM or legal review. |
| **Nikto** | Code GPL-3.0, but the **databases are proprietary**: only distributable as part of official Nikto, and the db_tests header says it may not be used with any software product without written permission. Do not include by default. |
| **SSLyze** | AGPL-3.0. |
| **AFL++** | AGPL-3.0 per GitHub metadata (core files may differ, unverified). |
| **Kiterunner, Arjun** | AGPL-3.0, and stale. |
| **testssl.sh, wapiti, OpenVAS scanner** | GPL-2.0. Subprocess use is fine; bundling carries GPL duties. |
| **MobSF, XSStrike** | GPL-3.0. mobsfscan is LGPL-3.0. |

No non-commercial-only license found among the recommended defaults.

## 1. Recommended default set

| Stage | Default | License |
|---|---|---|
| Endpoint discovery from source | OWASP Noir | MIT |
| Recon / surface | subfinder, dnsx, httpx, naabu (connect scan), katana, tlsx | MIT |
| Web DAST | ZAP (Automation Framework) | Apache-2.0 |
| Template checks | nuclei + nuclei-templates | MIT |
| API fuzzing | Schemathesis | MIT |
| GraphQL | ZAP graphql job + graphql-cop | Apache / MIT |
| Content discovery | ffuf | MIT |
| XSS verification | dalfox v3 | MIT |
| TLS | testssl.sh (external process) | GPL-2.0 |
| Mobile static | mobsfscan (MobSF opt-in) | LGPL / GPL |

Opt-in: CATS, RESTler, wapiti, sqlmap, nmap, amass, MobSF, OpenVAS. Skip by default: Nikto, Akto, SSLyze, batchql, XSStrike, Kiterunner, IAST.

Default profile should be **passive + light** (noir, subfinder, httpx, tlsx, testssl, ZAP baseline). Anything marked A needs an explicit scope file and authorization flag in Saber, enforced by Saber (host allowlist), not by the agent's judgement.

## 2. Noir -> ZAP integration

Repo https://github.com/owasp-noir/noir | MIT | active (v1.6.0, 2026-12-10) | image `ghcr.io/owasp-noir/noir:1.6.0` (no `v` prefix) | P (A only with `--probe*` / `--status-codes`).

```bash
# Inventory (JSON) and OpenAPI 3 export
docker run --rm -v "$PWD:/tmp" ghcr.io/owasp-noir/noir:1.6.0 \
  noir scan /tmp -f json --include path,techs --no-log -o /tmp/noir.json
docker run --rm -v "$PWD:/tmp" ghcr.io/owasp-noir/noir:1.6.0 \
  noir scan /tmp -u https://staging.example.test -f oas3 --no-log -o /tmp/noir-oas3.json
```
Formats: json, jsonl, yaml, oas2, oas3, sarif, curl, and more. Useful: `--strict` (exit 2 if an analyzer failed or skipped a file), `--diff-ref main --fail-on added,auth-removed` (exit 3).

**Path A (recommended): OpenAPI import via ZAP Automation Framework.** Offline, reproducible, no proxy daemon.
**Path B: replay through a running ZAP proxy.**
```bash
noir scan ./src -u http://localhost:3000 --probe-via http://localhost:8080 \
  --probe-header "Authorization: Bearer $TOKEN" --probe-skip "DELETE"
```
- `--probe-via` needs an explicit port. Do not also pass `--probe` (requests are sent twice).
- Path placeholders are filled only for GET/HEAD/OPTIONS/QUERY; POST/PUT/PATCH/DELETE keep the literal `{id}`. Override with `--pvalue path=id=42` (applies to all verbs, including DELETE).
- `--probe-via` always skips TLS verification.
- v0 names (`--send-proxy`, `-b`) still work as aliases; the 2024 ZAP blog uses them.

Also documented (Noir docs / ZAP blog): `./zap.sh -openapifile ./doc.json -openapitargeturl <TARGET> -cmd -autorun zap.yaml`, or `zap-baseline.py -t <T> -z "-openapifile /zap/doc.json -openapitargeturl <T>"`.

Merged-route caveat: in monorepos, same method+path from two projects merges into one operation (`x-noir-projects`); scan each project separately.

### ZAP Automation Framework plan (`saber-zap.yaml`)
Job names and parameters taken from ZAP docs; the assembled file has not been run (validate with `zap.sh -cmd -autocheck`). Report template ids `traditional-json` and `sarif-json`; confirm with `-autogenmax`.

```yaml
env:
  contexts:
    - name: app
      urls: ["${TARGET}"]        # omit default ports :80/:443
  parameters:
    failOnError: true
    failOnWarning: false
    progressToStdout: true
jobs:
  - type: passiveScan-config
    parameters: {maxAlertsPerRule: 10}
  - type: openapi
    parameters:
      apiFile: noir-oas3.json    # relative to the plan directory
      targetUrl: "${TARGET}"
      context: app
  - type: spider
    parameters: {context: app, maxDuration: 5}
  - type: passiveScan-wait
    parameters: {maxDuration: 5}
  - type: activeScan             # remove for passive profile
    parameters: {context: app, maxScanDurationInMins: 60}
  - type: report
    parameters: {template: traditional-json, reportDir: /zap/wrk, reportFile: zap.json}
  - type: report
    parameters: {template: sarif-json, reportDir: /zap/wrk, reportFile: zap.sarif.json}
  - type: exitStatus
    parameters: {errorLevel: High, warnLevel: Medium}
```
```bash
docker run --rm -v "$PWD:/zap/wrk/:rw" -e TARGET=https://staging.example.test \
  ghcr.io/zaproxy/zaproxy:stable zap.sh -cmd -autorun /zap/wrk/saber-zap.yaml
```
Exit codes: 0 ok, 1 errors, 2 warnings. The spider is itself light-active.

## 3. Web DAST

### OWASP ZAP
https://github.com/zaproxy/zaproxy | Apache-2.0 | active (weekly w2026-12-23) | `ghcr.io/zaproxy/zaproxy:stable` or `zaproxy/zap-stable` (also `bare`, `weekly`) | command: section 2 | JSON, SARIF, XML, HTML, MD | web, OpenAPI, GraphQL, SOAP, Postman | passive rules P, spider L, activeScan **A**.

### nuclei
https://github.com/projectdiscovery/nuclei (templates: .../nuclei-templates) | MIT both | active (v3.11.1, 2026-08-08; repo pushed 2026-12-24) | `projectdiscovery/nuclei` | **A** (severity varies by template).
```bash
nuclei -l targets.txt -jsonl -o nuclei.jsonl -se nuclei.sarif -or -ot -silent -duc -ni -rl 50 -etags dos,fuzz,intrusive
nuclei -l noir-oas3.json -im openapi -dast -jsonl -o nuclei-dast.jsonl -duc   # fuzz API
```
`-ni` disables interactsh (public OOB server receives callbacks; self-host or disable). `-duc` stops auto-update, so Saber must pin and update templates itself. `-code` runs local code templates: never enable for untrusted templates. `-im openapi` also accepts Noir output; required-parameter handling unverified.

### wapiti
https://github.com/wapiti-scanner/wapiti | GPL-2.0 | active (3.3.8, 2026-12-18) | **no official published image found**; repo has a Dockerfile | **A**.
```bash
wapiti -u https://target/ --scope folder --swagger noir-oas3.json --flush-session \
  --max-scan-time 1800 --no-bugreport -f json -o wapiti.json
```
Formats: json, xml, csv, md, html, txt (no SARIF).

### Nikto (not default, see licensing)
https://github.com/sullo/nikto | GPL-3.0 code, restricted databases | active (2.6.1, 2026-07-31) | `ghcr.io/sullo/nikto:2.6.1` | **A**.
```bash
docker run --rm -v "$PWD:/tmp" ghcr.io/sullo/nikto:2.6.1 -h https://target -o /tmp/nikto.json -Format json -ask no -nointeractive -maxtime 30m
```
JSON, XML, CSV, HTML, SARIF support unverified. `-ask no` prevents submitting data upstream (default config is UPDATES=yes). `-nointeractive` from Nikto docs generally, unverified in current source.

### sqlmap (opt-in plugin)
https://github.com/sqlmapproject/sqlmap | GPL-2.0+ with derived-work clarification | active (tag 1.10, 2026-01-01; commits to 2026-12-25) | no official image (`secsi/sqlmap` is third-party) | **A**, can read/modify data.
```bash
python sqlmap.py -u 'https://target/item?id=1' --batch --level=1 --risk=1 --report-json=sqlmap.json --output-dir=out
python sqlmap.py --openapi noir-oas3.json --openapi-base https://target --batch --report-json=sqlmap.json
```
`--report-json` and `--openapi` confirmed in current `lib/parse/cmdline.py`; the tagged 1.10 release may predate them (unverified). Saber should forbid `--os-shell`, `--dump*`, risk 3.

### dalfox
https://github.com/hahwul/dalfox | MIT | active (v3.3.0; v2 line still patched, v2.13.2 2026-12-23) | `ghcr.io/hahwul/dalfox:v3.3.0` (no entrypoint; Docker Hub `latest` may be a v2 patch, so pin) | XSS | **A**.
```bash
docker run --rm -v "$PWD:/data" ghcr.io/hahwul/dalfox:v3.3.0 \
  ./dalfox scan /data/urls.txt -f json -o /data/dalfox.json -S --rl 20
```
Formats: plain, json, jsonl, markdown, sarif, toml. Inputs: url, file, raw-http, HAR, OpenAPI, Postman (`-i`). Exit 0 clean, 1 findings, 2 error/incomplete. TLS verification is **off** by default (`--insecure=false` to enforce).

### XSStrike
GPL-3.0, last commit 2025-04-26. Stale; use dalfox.

## 4. API security and fuzzing

### Schemathesis (default)
https://github.com/schemathesis/schemathesis | MIT | very active (v4.36.5, 2026-12-22) | `schemathesis/schemathesis` (Docker Hub, updated 2026-12-25) | OpenAPI, GraphQL, gRPC extra | **A** (sends mutating requests).
```bash
docker run --rm -v "$PWD:/work" schemathesis/schemathesis:4.36.5 run /work/openapi.json \
  --url https://staging.example.test -H "Authorization: Bearer $TOKEN" \
  -c all -n 50 --rate-limit 20/s --exclude-method DELETE --report junit,har,ndjson,json --report-dir /work/st
```
Image tag format for 4.36.5 unverified. Exact exit codes unverified. Note: Noir-generated specs have weak schemas (generic `object` responses), so conformance checks are only meaningful with a real spec; with Noir specs restrict to `-c not_a_server_error`.

### CATS
https://github.com/Endava/cats | Apache-2.0 | active (16.0.1, 2026-12-19; 16.0 broke flags and report formats) | **no official image found**; native binary or `cats.jar` (Java 25+) | OpenAPI | **A**, very noisy.
```bash
cats -c openapi.json -s https://target -H "Authorization=Bearer $TOKEN" \
  --reportFormat SARIF,JUNIT,HAR -o cats-report --maxRequestsPerMinute=600 -X GET,POST -j
```
`-b` blackbox mode reduces noise; `--dryRun` prints plan without traffic. Header syntax is documented as `-H name=value`.

### RESTler
https://github.com/microsoft/restler-fuzzer | MIT | **low maintenance**, not archived (last release v9.3.1 2025-01-30, last commit 2026-02-13) | no published official image; `docker build -t restler .` | OpenAPI, stateful | **A**, fuzz mode can cause outages.
```bash
Restler compile --api_spec /abs/openapi.json
Restler test      --grammar_file Compile/grammar.py --dictionary_file Compile/dict.json --settings Compile/engine_settings.json
Restler fuzz-lean --grammar_file Compile/grammar.py --dictionary_file Compile/dict.json --settings Compile/engine_settings.json
```
Output: log directory with JSON files (e.g. `speccov.json`, bug buckets); no SARIF. Target/port/TLS flags not captured here (see docs/user-guide).

### Akto (skip)
https://github.com/akto-api-security/akto | MIT (tests-library MIT) | active (v2.55.8, 2026-12-24), but the README is now about **AI-agent/MCP security**; API testing docs still exist | CLI image `aktosecurity/akto-api-testing-cli` requires a running dashboard plus `AKTO_API_KEY`, `AKTO_DASHBOARD_URL`, `API_COLLECTION_ID`, `TEST_IDS`; output is `output.txt`. Not a standalone headless scanner. **A**.

### GraphQL
| Tool | Repo / license | Status | Command / output | A/P |
|---|---|---|---|---|
| graphql-cop | github.com/dolevf/graphql-cop, MIT | v1.16, 2025-11-20; slow | `graphql-cop.py -t https://t/graphql -o json`; image `dolevf/graphql-cop` is from 2025-05, older than latest, so build from repo | **A** (includes DoS-style checks; exclude with `-e`) |
| graphw00f | github.com/dolevf/graphw00f, BSD-3 | 1.2.1 (2025-04), commits 2026-05 | `python3 main.py -d -f -t https://t -o out.json` (output format unverified); no official image found | L |
| clairvoyance | github.com/nikitastupin/clairvoyance, Apache-2.0 | v2.5.5, 2025-12-05 | `clairvoyance https://t/graphql -o schema.json`; image `nikitastupin/clairvoyance`; recovers schema when introspection is off | **A** (wordlist brute force) |
| ZAP graphql job | Apache-2.0 | active | `- type: graphql` with `endpoint`, `schemaFile`/`schemaUrl` | import L, scan A |
| batchql | github.com/assetnote/batchql, no license | **abandoned** (2021) | do not ship | A |

### Code-level fuzzing
| Tool | License | Status | Notes |
|---|---|---|---|
| AFL++ https://github.com/AFLplusplus/AFLplusplus | AGPL-3.0 | active | C/C++; image `aflplusplus/aflplusplus` (unverified); crash files + stats, needs harness |
| libFuzzer (in LLVM) | Apache-2.0 w/ LLVM exception | maintenance mode (unverified) | `-max_total_time=60 -artifact_prefix=crashes/` |
| Jazzer / Jazzer.js https://github.com/CodeIntelligenceTesting/jazzer | Apache-2.0 per GitHub | active (commits 2026-11) | JVM / JS |
| Atheris https://github.com/google/atheris | Apache-2.0 | low activity (2026-06) | Python |
| ClusterFuzzLite https://github.com/google/clusterfuzzlite | Apache-2.0 (unverified) | low (2026-02) | CI fuzzing, SARIF support unverified |
| Go native | BSD | active | `go test -fuzz=FuzzX -fuzztime=60s -json` |

Local execution of the user's code (not network-intrusive), but run sandboxed. Not a v1 default: each needs harnesses.

## 5. Recon and attack surface

All ProjectDiscovery tools: MIT, active (releases Oct-Dec 2026), images `projectdiscovery/<name>` on Docker Hub. Always pass `-duc` (check each supports it) to stop auto-update.

| Tool | Release | Headless command | Output | Targets | A/P |
|---|---|---|---|---|---|
| subfinder | v2.17.0 | `subfinder -d example.com -oJ -cs -silent -o subs.jsonl` | JSONL | domains | **P** (third-party sources; API keys optional) |
| dnsx | repo active; Hub image date 2025-02, verify tag | `dnsx -l subs.txt -a -resp -json -silent` | JSONL | DNS | L |
| httpx | v1.13.1 | `httpx -l hosts.txt -json -sc -title -td -silent -duc` | JSONL | hosts/URLs | L |
| naabu | v2.8.0 | `naabu -list hosts.txt -s c -p - -rate 500 -json -silent` (`-passive` uses Shodan InternetDB) | JSONL | hosts/CIDR | **A** (`-passive` P) |
| katana | v1.9.0 | `katana -u https://t -jc -kf robotstxt,sitemapxml -d 3 -fs fqdn -jsonl -silent -duc` (`-headless -system-chrome`) | JSONL | web | **A** (crawler can trigger actions) |
| tlsx | v1.5.4 | `tlsx -l hosts.txt -san -cn -json -silent` | JSONL | TLS | L |
| interactsh | v1.4.1, MIT | OOB server; self-host | JSON | OOB callbacks | A support |

### ffuf
https://github.com/ffuf/ffuf | MIT | v2.3.0 (2026-09-09), moderate | **no official image found** | **A**.
```bash
ffuf -u https://target/FUZZ -w words.txt -ac -rate 50 -noninteractive -s -of json -o ffuf.json
```
`-of` json, ejson, html, md, csv, ecsv; `-json` streams NDJSON. Alternatives: feroxbuster (MIT, active), gobuster (Apache-2.0, active).

### Amass (opt-in)
https://github.com/owasp-amass/amass | Apache-2.0 | v5.1.3 (2026-10-25) | `owaspamass/amass` | v5 is database/engine-based and differs from v4 flags; exact headless JSON command **unverified**. Passive or active depending on mode. subfinder covers the default need.

## 6. Network and TLS

### Nmap (opt-in, user-installed)
https://github.com/nmap/nmap | NPSL 0.95 | active (tag v7.992, 2026-10-12) | **no official image** (`instrumentisto/nmap` third-party, updated 2026-01) | **A**.
```bash
nmap -sT -sV --top-ports 1000 --noninteractive -oX nmap.xml target
```
XML (`-oX -` for stdout). `-sS`/`-O` need root. naabu + httpx cover the MIT default path.

### Greenbone OpenVAS (skip for CLI v1)
https://github.com/greenbone/openvas-scanner | GPL-2.0 | active (v23.54.2, 2026-12-22) | heavy multi-container stack with feed; feed licensing unverified | **A**.

### testssl.sh (default TLS)
https://github.com/testssl/testssl.sh | GPL-2.0 | active (3.2.5, 2026-11-04) | `ghcr.io/testssl/testssl.sh:3.2` (Docker Hub image to be retired 2026-12-31) | TLS on any port | L (many handshakes, vuln probes; treat as needing scope).
```bash
docker run --rm -v "$PWD/out:/out" ghcr.io/testssl/testssl.sh:3.2 \
  --jsonfile /out/tls.json --warnings off --color 0 --quiet target:443
```
Flat JSON array (`--jsonfile`), nested (`--jsonfile-pretty`), CSV, HTML. `/out` must be writable by the container user; existing files are an issue (unverified). `--severity LOW` drops OK/INFO, so absence is not a pass.

### SSLyze (alternative)
https://github.com/nabla-c0d3/sslyze | **AGPL-3.0** | active (7.0.1, 2026-12-06) | `nablac0d3/sslyze` | `sslyze --json_out=tls.json target:443` (plus `--mozilla_config`/`--tls_config`; README examples differ, check `--help` for the pinned version) | L.

## 7. Mobile

### mobsfscan (default, static source)
https://github.com/MobSF/mobsfscan | LGPL-3.0 | active (1.2.0, 2026-11-14) | `opensecurity/mobsfscan` | Android/iOS/JS source | **P**.
```bash
docker run --rm -v "$PWD:/src" opensecurity/mobsfscan /src --sarif --output /src/mobsf.sarif --no-fail
```
Also `--json`, `--sonarqube`, `--gitlab-sast`.

### MobSF (opt-in, binaries)
https://github.com/MobSF/Mobile-Security-Framework-MobSF | GPL-3.0 | active (v4.7.1, 2026-12-07) | `opensecurity/mobile-security-framework-mobsf` | APK/IPA/APPX | static **P**, dynamic **A** (needs device/emulator). Server + REST API:
```bash
docker run -d -p 127.0.0.1:8000:8000 -e MOBSF_API_KEY=$KEY opensecurity/mobile-security-framework-mobsf:latest
curl -H "Authorization: $KEY" -F 'file=@app.apk' http://127.0.0.1:8000/api/v1/upload
curl -H "Authorization: $KEY" --data-urlencode "hash=$H" http://127.0.0.1:8000/api/v1/scan
curl -H "Authorization: $KEY" --data-urlencode "hash=$H" http://127.0.0.1:8000/api/v1/report_json
```
Endpoints confirmed in `urls.py`; `MOBSF_API_KEY` env and auth header from prior knowledge (unverified). JSON and PDF output. Change default web credentials.

Noir also lists mobile endpoint support (deep links etc.). appshark (Apache-2.0, last push 2026-09) is an Android taint alternative.

## 8. IAST

**No viable maintained open-source IAST found.** Do not ship IAST in v1.

| Project | License | State |
|---|---|---|
| DongTai https://github.com/HXSecurity/DongTai | Apache-2.0 | stale: last commit 2025-05, last server release 1.16.0 (2023-11); Java agent 2023, Python agent 2022 |
| OpenRASP https://github.com/baidu/openrasp | Apache-2.0 | last release 1.3.7 (2022-01); effectively abandoned |
| openrasp-iast https://github.com/baidu-security/openrasp-iast | license unverified | last commit 2022-07 |

None is flagged archived in what was checked, but all are stale. Alternative: correlate Noir `--ai-context` (route -> sinks) with DAST findings, or OpenTelemetry-style tracing during ZAP runs.

## 9. Suggested pipeline and integration notes

```
noir (source) ──> oas3 ──┬─> ZAP AF (openapi + activeScan)
                         ├─> schemathesis
                         └─> nuclei -im openapi -dast
subfinder > dnsx > naabu > httpx > katana ──> nuclei / ZAP / dalfox
testssl, tlsx ── TLS          mobsfscan ── mobile
```
- Normalize to SARIF. Native SARIF: ZAP, nuclei, dalfox, CATS, Noir, mobsfscan. Need converters: Schemathesis, testssl, wapiti, ffuf, ProjectDiscovery recon JSONL, nmap XML.
- Pin image digests and nuclei template revision; disable auto-updates.
- Gate every A tool: explicit scope allowlist, rate limit, max duration, method deny-list (DELETE by default), no production by default.
- Treat scanner output as untrusted input to the agent (responses, titles and banners can carry prompt injection).
- Secrets: pass tokens by env or file, not argv where possible; request/response dumps (nuclei without `-or`, HAR reports) can contain them.

## 10. Open items (unverified)
ZAP plan end to end and report template ids; Schemathesis image tag and exit codes; Amass v5 CLI; image names for AFL++; Nikto SARIF and `-nointeractive`; MobSF env/auth details; SSLyze 7 flags; `-duc` support per PD tool; sqlmap tagged-release feature parity; OpenVAS feed licensing.

## Sources
GitHub repos above (metadata, release/commit Atom feeds, LICENSE files); https://owasp-noir.github.io/noir/ ; https://www.zaproxy.org/docs/ ; https://www.zaproxy.org/blog/2024-11-11-powering-up-dast-with-zap-and-noir/ ; https://schemathesis.readthedocs.io/en/stable/reference/cli/ ; https://endava.github.io/cats/ ; https://docs.akto.io/ ; https://dalfox.hahwul.com/ ; https://nmap.org/npsl/ ; https://cirt.net/Nikto-Licensing ; Docker Hub and GHCR tag APIs.
