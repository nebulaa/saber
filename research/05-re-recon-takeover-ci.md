# Saber research 05: RE/binary, recon/OSINT, subdomain takeover, CI/CD scanners

Checked 2026-12-26 against GitHub repo pages, release/commit/advisory feeds, raw source/docs, and GHCR/Docker Hub tag APIs. **No tool was executed**: commands come from source/docs and each needs a smoke test. "unverified" = not confirmed. License notes are not legal advice.

Legend: **P** passive (no traffic to target; includes offline file analysis) · **L** light active · **A** active/intrusive (written authorization + Saber-enforced scope).
"Image: none found" = no anonymous pull from GHCR/Docker Hub under the obvious name; build our own.
Date in parentheses = latest release.

## 0. Read first

1. **Analyzers are attack surface.** Saber feeds them hostile input. Recent advisories: Ghidra (several, incl. file deletion/write; fixed 12.2), radare2 command exec via crafted RPRJ project (<=6.2.6, fixed 6.2.8), jadx XAPK plugin-planting RCE (fixed 1.5.6), Apktool arbitrary write (fixed 3.0.2), BBOT gitdumper RCE and token leaks (fixed 3.1.1), Betterleaks git textconv RCE (fixed v1.10.0), YARA-X multithread heap corruption (1.24.0; use >=1.25.0, unverified as the fix version). Run every analyzer in a throwaway container: `--network none`, non-root, read-only input, no secrets, CPU/mem/time limits.
2. **Java4Shell (CVE-2026-114938, 2026-11-17)** hits Java 17.0.6+ on x86-64 (Base64 intrinsic). Ghidra, jadx, Apktool images need a fixed JDK (17.0.21.1 / 21.0.13.1 / 25.0.5.1 / 27.0.1.1), or `-XX:-UseBASE64Intrinsics`. jadx 1.5.7 fixes its bundled-JRE builds.
3. **Scanner supply chain.** Trivy (March 2026) and Checkmarx KICS (March to May 2026) were compromised by TeamPCP: tags force-moved, Docker images overwritten. I found no reports of compromise for tools recommended here (search, not proof). Pin images by digest and actions by SHA; give scanners least-privilege read-only tokens.
4. **License traps**

| Tool | Issue |
|---|---|
| BBOT, BadDNS, dnsReaper, TruffleHog | AGPL-3.0. Run unmodified as separate processes; do not import as libraries or offer a modified copy as a service without legal review |
| waybackurls | **No LICENSE file** (all rights reserved). Do not bundle; gau covers it |
| GPL-2/3: EMBA, gowitness, puredns, shuffledns, theHarvester, subzy, octoscan, Rizin (LGPL-3 with GPL parts) | Subprocess use is fine; bundling carries GPL duties |
| can-i-take-over-xyz data | CC-BY-4.0: attribute |
| Neo23x0/signature-base | Detection Rule License 1.1: attribution conditions |
| YARA Forge rule packs | Tool GPL-3.0; bundled rules keep their authors' licenses. Check per rule before redistribution |
| Harden-Runner | Action is Apache-2.0, but free tier = public repos on GitHub-hosted runners only; **no-op on self-hosted** without paid plan |

## 1. Recommended defaults

| Category | Default | Opt-in |
|---|---|---|
| Triage (any artifact) | file type via Detect-It-Easy, YARA-X, capa, FLOSS, checksec | BinSkim |
| Native RE (agent) | Ghidra 12.2 + pyghidra-mcp; radare2/rizin for quick facts | cwe_checker, angr, r2mcp |
| Mobile binary | jadx + apktool (mobsfscan is in file 02) | jadx MCP |
| Firmware | binwalk v3 | EMBA (privileged, heavy) |
| Recon | existing PD stack + gau, BBOT (passive preset) | amass, theHarvester, puredns, gowitness |
| Cloud assets | BBOT bucket modules, S3Scanner | cloud_enum |
| GitHub org secrets | Betterleaks (MIT) | TruffleHog (AGPL, verification) |
| Takeover | BadDNS + nuclei `takeover` templates | subjack, dnsReaper (cloud zone audit) |
| CI static | zizmor, actionlint, poutine, checkov | octoscan, plumber |
| CI posture / pin | scorecard, legitify, pinact | ratchet, Harden-Runner |
| CI offensive (A) | none by default | Gato-X, Trajan |

Skip: assetfinder, waybackurls, SpiderFoot, Gato, Glato, Raven, subzy.

---

## 2. Reverse engineering, binary, firmware, mobile

All are P and offline unless noted. "Native JSON" matters because the agent consumes output.

| Tool | Repo (github.com/) | License | Status | Official image | Targets / output |
|---|---|---|---|---|---|
| Ghidra | NationalSecurityAgency/ghidra | Apache-2.0 | 12.2 (2026-10-22), active | none found; community `blacktop/ghidra:12.2.0` | PE/ELF/Mach-O/raw/...; output via your scripts |
| radare2 | radareorg/radare2 | LGPL-3 (unverified, not auto-detected) | 6.2.6 tag; advisory names 6.2.8 as fixed | `radare/radare2` (6.2.6) | binaries; JSON (`*j` cmds) |
| Rizin | rizinorg/rizin | LGPL-3.0 + GPL-3.0 | 0.9.1 (2026-06-29), active | `rizin/rizin:v0.9.1` | binaries; JSON |
| capa | mandiant/capa | Apache-2.0 (rules too) | v10.0.0 (2026-10-16) | none found; standalone binary | PE/ELF/.NET/shellcode/sandbox reports; JSON |
| FLOSS | mandiant/flare-floss | Apache-2.0 | stable v3.2.0; 4.0 alpha (flags and JSON schema change) | none found | PE/shellcode; JSON |
| YARA-X | VirusTotal/yara-x | BSD-3 | v1.25.0 (2026-11-26) | none found | any file; json/ndjson |
| YARA classic | VirusTotal/yara | BSD-3 | 4.6.0 (2026-11-16) | `blacktop/yara` stale (2022) | text only; prefer YARA-X |
| Detect-It-Easy | horsicq/Detect-It-Easy | MIT | DB updated 2026-12 | unverified | file type/packer; JSON |
| binwalk v3 | ReFirmLabs/binwalk | MIT | release v3.1.0 (2024-10), commits to 2026-08 | Dockerfile in repo; Hub image stale (2025-08) | firmware; JSON log |
| EMBA | e-m-b-a/emba | GPL-3.0 | v2.0.6 (2026-12-18), very active | `embeddedanalyzer/emba:2.0.6a` | firmware; HTML/CSV/CycloneDX SBOM |
| checksec | slimm609/checksec | BSD | 3.2.0 (2026-06-17) | `slimm609/checksec` (Hub) | ELF; json/yaml/xml |
| BinSkim | microsoft/binskim | MIT | v4.4.9.14 (2026-11-10) | none found; NuGet/dotnet | PE, ELF, Mach-O; SARIF |
| cwe_checker | fkie-cad/cwe_checker | LGPL-3.0 | v0.9 (2024-08), commits to 2026-09 | `ghcr.io/fkie-cad/cwe_checker:stable` (x86 host) | ELF x86/ARM/MIPS/PPC, experimental bare metal; JSON |
| angr | angr/angr | BSD-2 | v10.0.10 (2026-12-25) | `angr/angr` stale (9.2.193) | Python library; use pip/uv |
| jadx | skylot/jadx | Apache-2.0 | 1.5.7 (2026-11-18) | none found | APK/DEX/AAB/XAPK; Java or JSON |
| Apktool | iBotPeaches/Apktool | Apache-2.0 | v3.0.3 (2026-07-20) | none official found | APK; smali + resources |

### Headless commands

```bash
# Ghidra: import, analyze, run your exporter, discard project. No built-in JSON export.
$GHIDRA/support/analyzeHeadless /tmp/proj p -import /in/sample -scriptPath /scripts \
  -postScript Export.java /out/result.json -analysisTimeoutPerFile 600 -max-cpu 4 -deleteProject
# Python (CPython/PyGhidra) scripts: use `support/pyghidraRun -H <same args>`

r2 -q -e scr.color=0 -c 'aaa;aflj' sample          # functions JSON
rabin2 -I -j sample                                # header/hardening facts
rizin -q -e scr.color=0 -c 'aaa;aflj' sample
rz-bin -I -j sample

capa -j -q sample > capa.json
floss -j -q sample > floss.json                    # decoding is slow
yr scan --output-format=ndjson -r rules.yar /in
diec --json sample                                 # unverified flag spelling

binwalk -q --log=/out/bw.json -e -M -d /out/ex fw.bin      # --log '-' = stdout
sudo ./emba -l /out/emba -f /in/fw.bin -p ./scan-profiles/default-sbom.emba

checksec file /in/bin --output json                # also: checksec dir <dir>
BinSkim analyze /in/bin --output /out/binskim.sarif
docker run --rm --network none -v "$PWD/bin:/input:ro" ghcr.io/fkie-cad/cwe_checker:stable /input --json --quiet

jadx -d /out/jadx --output-format json --log-level error app.apk
apktool d -f -q -o /out/apktool app.apk
```

Notes:
- EMBA runs a **privileged** container, mounts /dev for emulation, and takes hours. Use a dedicated VM, never the agent host. Profiles: `quick-scan`, `default-sbom`, `default-scan`, `default-scan-emulation`. SBOM file path inside the log dir is unverified.
- binwalk extraction writes attacker-controlled files. CVE-2026-7179 (path traversal) affects the Python 2.4.3 line; v3 (Rust) is reported unaffected. Never use distro `binwalk` 2.x.
- angr has no scan CLI: expose as a sandboxed "write and run script" skill only.
- LIEF (Apache-2.0, 1.0.0) is a good in-process parser for PE/ELF/Mach-O facts.

### Agent integrations (MCP)

| Server | License / status | Headless? | Verdict |
|---|---|---|---|
| clearbluejar/pyghidra-mcp | Apache-2.0, v0.3.0 (2026-11-02), active | **Yes**, stdio or streamable HTTP, CLI client, `ghcr.io/clearbluejar/pyghidra-mcp:0.3.0` | **Default** |
| bethington/ghidra-mcp | Apache-2.0, 7.2.0 (2026-12-15), very active | Yes (headless server, Docker); token required off loopback; ~200 tools including writes | Alternative; large tool surface |
| LaurieWired/GhidraMCP | Apache-2.0, 2.0 (2026-10-10) | Needs GUI plugin | Skip. Issue #141 reported unauthenticated 0.0.0.0 HTTP (current fix status unverified) |
| 13bm/GhidraMCP | Apache-2.0, 0.2.2 (2026-03) | Needs GUI | Skip |
| radareorg/radare2-mcp | MIT, 1.9.0 (2026-10-15) | Yes, stdio/HTTP | Good light option |
| zinja-coder/jadx-mcp-server | Apache-2.0, commits 2026-10, no releases | Needs jadx-gui plugin (unverified) | Skip; call jadx CLI |
| mrexodia/ida-pro-mcp | MIT | Needs commercial IDA; author points to Hex-Rays official MCP | Out |

```bash
uvx pyghidra-mcp -t stdio /abs/path/sample
docker run -i --rm --network none -v "$PWD/bin:/binaries:ro" ghcr.io/clearbluejar/pyghidra-mcp:0.3.0 -t stdio /binaries/sample
r2mcp -R -s /abs/samples        # -R read-only, -s sandbox dir. Never pass -r (enables run_* tools)
```
Strings, symbols and decompiled text from samples are **untrusted prompt input**. Delimit them, and never let an analysis session hold shell or network tools at the same time.

### Malware triage pipeline (static only)
`sha256` → diec (type/packer) → `yr scan` (YARA Forge core pack) → `capa -j` → `floss -j` → checksec/rabin2 → Ghidra only if flagged. capa also consumes CAPE/DRAKVUF/VMRay reports; Saber should not detonate samples itself.

---

## 3. Recon and OSINT

| Tool | Repo (github.com/) | License | Status | Official image | Class |
|---|---|---|---|---|---|
| BBOT | blacklanternsecurity/bbot | **AGPL-3.0** | v3.1.1 (2026-12-17), very active | `blacklanternsecurity/bbot:3.1.1` (use >=3.1.1) | P with `-rf passive`, else A |
| amass | owasp-amass/amass | Apache-2.0 | v5.1.3 (2026-10-25) | `owaspamass/amass:v5.1.3` (`caffix/amass` is dead, 2023) | P default; `-active`/`-brute` A |
| theHarvester | laramies/theHarvester | GPL-2.0 | 4.11.1 (2026-06), commits 2026-12 | `ghcr.io/laramies/theharvester` (only `latest`/`master` tags) | P; `-r -c -n -t -a --screenshot` A |
| gau | lc/gau | MIT | v2.2.4 (2024-10), commits 2026-10 | `sxcurity/gau` (2024) | P |
| waybackurls | tomnomnom/waybackurls | **none** | 2022, abandoned | none | P |
| assetfinder | tomnomnom/assetfinder | MIT | last commit 2020, abandoned | none | P |
| SpiderFoot | smicallef/spiderfoot | MIT | v4.0 (2022), last commit 2023, stale | none official found | P/A by use case |
| puredns | d3mondev/puredns | GPL-3.0 | v2.1.1 (2023), commits 2026-02 | none found; needs massdns | A (DNS volume) |
| shuffledns | projectdiscovery/shuffledns | GPL-3.0 | v1.2.1 (2025-12), active | Hub image stale (v1.0.8, 2022) | A |
| gowitness | sensepost/gowitness | GPL-3.0 | 3.2.2 (2026-10) | `ghcr.io/sensepost/gowitness:3.2.2` | L |
| cloud_enum | initstring/cloud_enum | MIT | 0.9 (2026-10); author says they rarely use it | none found | A (probes provider endpoints) |
| S3Scanner | sa7mon/S3Scanner | MIT | v3.1.1 (2024-09), commits 2026-07 | `ghcr.io/sa7mon/s3scanner:v3.1.1` | A |
| Betterleaks | betterleaks/betterleaks | MIT | v2.0.3 (2026-12-17) | `ghcr.io/betterleaks/betterleaks:v2.0.3` | P toward target; validation calls providers with found secrets |
| Gitleaks | gitleaks/gitleaks | MIT | v8.30.1; feature complete, security patches only | `ghcr.io/gitleaks/gitleaks` | P |
| TruffleHog | trufflesecurity/trufflehog | **AGPL-3.0** | v3.101.0 (2026-12-22) | `trufflesecurity/trufflehog:3.101.0` | verification = **A** (uses the credential) |

```bash
bbot -t example.test -p subdomain-enum -rf passive -y -om json -o /out -n run1     # drop -rf for active
amass enum -d example.test -dir /out/amass -timeout 30
amass subs -d example.test -dir /out/amass -names -ip -o /out/amass.txt            # text; no JSON flag seen
theHarvester -d example.test -b crtsh,certspotter,commoncrawl -f /out/th           # .jsonl/.json/.xml
gau --json --subs --o /out/gau.jsonl example.test
puredns bruteforce words.txt example.test -r resolvers.txt --write /out/valid.txt --write-massdns /out/massdns.txt -q
shuffledns -d example.test -w words.txt -r resolvers.txt -mode bruteforce -j -o /out/sd.jsonl
gowitness scan file -f urls.txt --write-jsonl --write-jsonl-file /out/gw.jsonl -s /out/shots
python sf.py -s example.test -u passive -o json -q
cloud_enum -k examplecorp -f json -l /out/cloud.json
s3scanner -bucket-file names.txt -provider aws -json          # NDJSON; -enumerate lists objects
trufflehog github --org=ORG --results=verified,unknown --json  # or --sarif; --no-verification = passive
```
Betterleaks: `betterleaks git <repo>` (clone org repos first); report flags for v2 are unverified, smoke test before wiring. Its v2 is new, so keep Gitleaks as fallback.

Notes:
- amass v5 is engine + database based: `enum` talks to a local engine (default 127.0.0.1:4000) that it may start in the background. Awkward for one-shot agent runs; hence opt-in.
- BBOT modules carry `passive/active/safe/loud/invasive` flags. Saber should map these to its authorization levels and block `invasive`/`loud` by default. Keys go in BBOT secrets config, not argv.
- Breach/credential data about people (theHarvester `breaches`, `people`; BBOT `dehashed`, `credshed`) is personal data: off by default, redact in agent context.
- Never "test" a found credential without explicit written permission.

---

## 4. Subdomain takeover

| Tool | Repo (github.com/) | License | Status | Image | Output |
|---|---|---|---|---|---|
| **BadDNS** | blacklanternsecurity/baddns | AGPL-3.0 | 2.5.0 (2026-10-09) | none (pip/pipx; also a BBOT module) | JSON with `-s` |
| **nuclei templates** | projectdiscovery/nuclei-templates | MIT | v10.5.4 (2026-12-04) | `projectdiscovery/nuclei` | JSONL/SARIF |
| subjack | haccer/subjack | MIT | v3.1.0 (2026-10-12), revived | none found | JSON file |
| dnsReaper | punk-security/dnsReaper | AGPL-3.0 | 2.0.3 (2025-10), nightly image current | `punksecurity/dnsreaper:2.0.3` | csv/json |
| subzy | PentestPad/subzy (moved from LukaSikic) | GPL-2.0 | v1.2.1 (2024-09), stale | none found | JSON |
| can-i-take-over-xyz | EdOverflow/can-i-take-over-xyz | CC-BY-4.0 | data, commits 2026-12 | n/a | `fingerprints.json` |
| can-i-take-over-dns | indianajson/can-i-take-over-dns | unverified | NS takeover reference | n/a | reference |

```bash
baddns -s sub.example.test                      # one target per run; loop. --min-confidence, -m, -n <resolvers>
nuclei -l hosts.txt -tags takeover -jsonl -o /out/takeover.jsonl
subjack -w hosts.txt -t 20 -ssl -a -m -ns -mail -o /out/subjack.json
docker run --rm -v "$PWD:/etc/dnsreaper:ro" punksecurity/dnsreaper:2.0.3 \
  file --filename /etc/dnsreaper/hosts.txt --out stdout --out-format=json --pipeline
subzy run --targets hosts.txt --output /out/subzy.json --vuln --hide_fails
```
- All are **L** (DNS + HTTP GET) but still scope-bound. **Detection only: claiming the dangling resource to prove it is A and needs a separate explicit approval.**
- dnsReaper is the best option when the user owns the zone: subcommands `aws`, `azure`, `cloudflare`, `digitalocean`, `godaddy`, `googlecloud`, `bind` read records directly (pass credentials by env/mounted file where possible, not argv).
- Fingerprints go stale as providers add domain verification; report "candidate" until a second engine or manual check agrees.
- Flow: subfinder/BBOT → dnsx → BadDNS + nuclei → dedupe → human verify.

---

## 5. CI/CD pipeline scanners

| Tool | Repo (github.com/) | License | Status | Image | Platforms | Class |
|---|---|---|---|---|---|---|
| **zizmor** | zizmorcore/zizmor | MIT | v1.33.1 (2026-11-22) | `ghcr.io/zizmorcore/zizmor:1.33.1` | GitHub Actions, Dependabot | P offline; online audits read GitHub API |
| **actionlint** | rhysd/actionlint | MIT | v1.7.12 (2026-03), commits 2026-04 | `rhysd/actionlint:1.7.12` | GHA | P |
| **poutine** | boostsecurityio/poutine | Apache-2.0 | v1.1.7 (2026-12-14) | `ghcr.io/boostsecurityio/poutine:1.1.7` | GHA, GitLab, Azure DevOps, Tekton | P (API read for remote) |
| **checkov** | bridgecrewio/checkov | Apache-2.0 | 3.4.17 (2026-12-24) | `bridgecrew/checkov:3.4.17` | GHA, GitLab, Azure, CircleCI, Bitbucket, Argo | P |
| octoscan | synacktiv/octoscan | GPL-3.0 | v0.1.7 (2026-03), commits 2026-12 | `ghcr.io/synacktiv/octoscan:v0.1.7` | GHA | P (one rule needs internet) |
| plumber | getplumber/plumber | MPL-2.0 | Hub 0.7.40 (2026-12-22); young | `getplumber/plumber:0.7.40` | GHA, GitLab | P (API read) |
| **scorecard** | ossf/scorecard | Apache-2.0 | v5.7.0 (2026-11; use >=5.7.0, credential-leak fix) | `ghcr.io/ossf/scorecard:v5.7.0` | GitHub, GitLab | P |
| **legitify** | Legit-Labs/legitify | Apache-2.0 | v1.0.11 (2025-01), last commit 2024-09: **stale** | `ghcr.io/legit-labs/legitify:1.0.11` | GitHub, GitLab org config | P (admin-level token) |
| **pinact** | suzuki-shunsuke/pinact | MIT | v5.0.2 (2026-10) | none found | GHA pinning | P; fix mode edits files |
| ratchet | sethvargo/ratchet | Apache-2.0 | v0.12.0 (2026-07) | `ghcr.io/sethvargo/ratchet:0.12.0` | GHA, GitLab, CircleCI, Cloud Build, Drone, Tekton | P; `pin` edits files |
| Harden-Runner | step-security/harden-runner | Apache-2.0 | v2.24.1 (2026-12-18) | it's an action | GHA runtime egress | defensive; advisories include DNS egress bypasses in Community tier |
| Gato-X | AdnaneKhan/Gato-X | Apache-2.0 | v1.4.0 (2026-04), commits 2026-10 | none; pip `gato-x` | GHA | **A** |
| Trajan | praetorian-inc/trajan | Apache-2.0 | v1.0.3 (2026-06), commits 2026-12 | none found | GitHub, GitLab, Azure DevOps (Jenkins "coming soon") | enumerate = read; `attack` = **A** |
| Raven | CycodeLabs/raven | Apache-2.0 | v1.0.9 (2024-05), stale; needs Neo4j+Redis | none found | GHA | P |
| Gato / Glato | praetorian-inc | Apache-2.0 | **both archived 2026-04-24** | - | - | skip |

```bash
zizmor --offline --format=json .                # or --format=sarif; online: --gh-token via env
actionlint -format '{{json .}}'
poutine analyze_local . --format sarif          # --fail-on-violation => exit 10
poutine analyze_org ORG --format json           # GH_TOKEN env; GitLab: --scm gitlab --scm-base-url URL
checkov -d . --framework github_actions gitlab_ci azure_pipelines circleci_pipelines bitbucket_pipelines \
  -o sarif --output-file-path /out --skip-download --soft-fail
octoscan scan ./repo --format sarif --disable-rules shellcheck
octoscan dl --org ORG --repo REPO --output-dir /out/wf      # token needed; pass carefully (--token is argv)
plumber analyze --output /out/plumber.json --sarif /out/plumber.sarif --print=false
  # local-only: PLUMBER_DISABLE_GITHUB_API=1 (API rules go silent)
scorecard --repo=github.com/ORG/REPO --format=json          # GITHUB_AUTH_TOKEN / GITLAB_AUTH_TOKEN env
SCM_TOKEN=... legitify analyze --org ORG --scm github -f json --output-file /out/legitify.json
pinact run --check --format sarif              # --no-api for offline
ratchet lint .github/workflows/ci.yml
gato-x e -r ORG/REPO -ss -oJ /out/gatox.json   # GH_TOKEN env; -ss skips secret enumeration
trajan github run ORG/REPO                     # writes ./trajan-out/; report: json, jsonl, md, html
```

Coverage gaps:
- **GitLab CI:** poutine, checkov, plumber, ratchet, legitify (org settings), scorecard, Trajan. No zizmor equivalent found.
- **Azure Pipelines:** poutine, checkov, Trajan. Few rules relative to GHA.
- **Jenkins:** no maintained OSS Jenkinsfile security scanner found in this pass. `jenkins-infra/jenkins-security-scan` is for Jenkins *plugin source*, not pipelines. Candidate: custom Semgrep/opengrep Groovy rules (unverified coverage), plus Trajan later.
- zizmor had a debug-logging credential leak in exactly 1.27.0 (fixed 1.28.0): never enable debug logs with a token.

**CI default:** `zizmor` + `actionlint` (GHA), `poutine` + `checkov` (multi-platform), `pinact --check`; with a read-only token add `scorecard` and `legitify`. Offensive tools only on explicit authorization; Gato-X `attack` creates repos, PRs and C2 on self-hosted runners, so Saber should not expose that subcommand at all.

---

## 6. Orchestrator requirements from this slice

1. Normalize to SARIF where native (checkov, zizmor, poutine, octoscan, BinSkim, plumber, pinact, TruffleHog); write JSON adapters for capa, FLOSS, YARA-X, binwalk, BadDNS, subjack, gau, BBOT.
2. Tokens via env or mounted files only (never argv); redact secrets before they reach the model.
3. Two sandbox profiles: **offline analyzer** (no network) and **recon** (egress through scope-enforcing proxy/DNS).
4. Per-tool capability label P/L/A enforced in code, with a scope file for L/A. Exploit-like actions (takeover claim, credential validation, Gato-X/Trajan attack) need separate approval.
5. Treat all tool output (banners, strings, decompilation, workflow text, web archives) as prompt-injection input.

## 7. Open verification items
Smoke-test every command; radare2 license and fixed release; diec flag; Betterleaks v2 report flags; EMBA SBOM path; jadx MCP headless capability; LaurieWired #141 status; image digests; transitive licenses of bundled images.
