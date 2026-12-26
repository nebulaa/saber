# Saber tool catalog (draft for review)

Compiled 2026-12-26 from `research/01`–`06`. **No tool has been run.** Commands, flags, output formats and image tags are in the research files and need a smoke test before an adapter is trusted.

**Columns.** *Set*: **D** runs by default when the target applies, **O** opt-in, **U** user installs it. *Tier*: **P** passive, **L** light, **I** intrusive, **X** exploit or credential (see `ARCHITECTURE.md` 5.3). *Licence* is flagged only where it restricts something; a dash means check the research file for the ordinary licence.

## Rules for every tool

- Pin by image digest or release checksum. Trivy and Checkmarx KICS were both compromised in 2026.
- Sandbox even static analyzers. Several have had code execution bugs triggered by the files they scan.
- Minimum versions: Opengrep 1.30.2 (use 2.x), Betterleaks 1.10.0 (use 2.x), cdxgen 13.11.0, Trivy 0.71.1, picklescan 1.0.4, BBOT 3.1.1, scorecard 5.7.0, jadx 1.5.6, Apktool 3.0.2, Ghidra 12.2. Java tools need a JDK patched for CVE-2026-114938.
- Telemetry, uploads and self-update off. Secret verification off.

## design

| Tool | Does | Set | Tier | Licence |
|---|---|---|---|---|
| grill-threat-model | STRIDE threat model grounded in code | D | P | MIT |
| OWASP ASVS 5.0 (data) | Security requirements; Saber builds the generator | D | P | CC-BY-SA |
| STRIDE GPT | Unattended first-pass threat model | O | P | - |
| pytm, Threagile | Threat model as code | O | P | - |

## code

| Tool | Does | Set | Tier | Licence |
|---|---|---|---|---|
| Opengrep + permissive and own rules | Multi-language SAST | D | P | LGPL; do not bundle Semgrep's rules |
| Bandit, gosec | Python, Go SAST | D | P | - |
| Kingfisher | Secrets | D | P | - |
| AI review (Saber) | Logic and authorization flaws | D | P | sends code to the model |
| Psalm, SpotBugs + FindSecBugs, Sobelow, ShellCheck, Flawfinder, mobsfscan | Language-specific | O | P | some GPL/LGPL |
| CodeQL | Deep dataflow | U | P | free only for open-source code and research |
| Brakeman | Ruby | U | P | commercial use needs a paid licence |
| Betterleaks, TruffleHog | Alternative secret engines | O | P | TruffleHog AGPL |
| claude-code-security-review, codex-security, Metis | External review agents | O | P | trusted code only |

## supply-chain

| Tool | Does | Set | Tier | Licence |
|---|---|---|---|---|
| Syft | SBOM | D | P | - |
| OSV-Scanner, Grype | Vulnerable and known-malicious dependencies | D | P | - |
| Grant | Licence policy | D | P | - |
| GuardDog | Heuristics on new or changed packages | D | P | - |
| govulncheck | Go reachability | D | P | - |
| OWASP dep-scan | Reachability for Java, JS, Python | O | P | v7 is very new |
| cdxgen, ScanCode, ORT | Deeper SBOM and licence analysis | O | P | cdxgen can run project code |

## build (images, IaC, CI)

| Tool | Does | Set | Tier | Licence |
|---|---|---|---|---|
| Syft + Grype | Container images, no Docker daemon | D | P | - |
| Trivy | Images, config, Kubernetes | O | P | digest pin mandatory |
| Checkov, Conftest | IaC and policy | D | P | - |
| Hadolint | Dockerfile lint | D | P | GPL |
| zizmor, actionlint, poutine | CI pipeline security | D | P | - |
| pinact, ratchet | Pin CI actions (used for fixes) | D / O | P | - |
| scorecard, legitify | Repo and org posture (needs token) | O | P | legitify stale |
| Dockle, octoscan, plumber, TFLint, KubeLinter | Extra checks | O | P | octoscan GPL |
| Harden-Runner | CI runtime egress control | O | - | no-op on self-hosted in the free tier |

Gaps: no maintained open-source Jenkinsfile scanner; nothing like zizmor for GitLab.

## artifact (binaries, firmware, mobile, models)

| Tool | Does | Set | Tier | Licence |
|---|---|---|---|---|
| ModelAudit, Fickling | ML model files | D | P | Fickling LGPL |
| Detect-It-Easy, YARA-X, capa, FLOSS, checksec | File triage | D | P | check each YARA rule set |
| jadx, apktool, mobsfscan | Mobile packages | D | P | - |
| Ghidra + pyghidra-mcp | Agent-driven reverse engineering | O | P | - |
| radare2, Rizin, cwe_checker, angr | Binary analysis | O | P | LGPL/GPL |
| binwalk v3, unblob | Firmware extraction | O | P | - |
| EMBA | Full firmware analysis; privileged, hours | U | P | GPL |
| BinSkim, ModelScan, picklescan | Extra checks | O | P | ModelScan inactive |
| MobSF | Mobile static and dynamic | O | I | GPL |

## test (DAST, API, TLS, fuzzing)

| Tool | Does | Set | Tier | Licence |
|---|---|---|---|---|
| OWASP Noir | Endpoints from source, fed to DAST | D | P | - |
| OWASP ZAP | Web and API DAST | D | L, active scan I | - |
| nuclei | Template checks | D | I | - |
| Schemathesis | API fuzzing from a schema | D | I | - |
| testssl.sh, tlsx | TLS | D | L | testssl GPL |
| dalfox | XSS | O | I | - |
| ffuf, feroxbuster, gobuster | Content discovery | O | I | - |
| graphql-cop, graphw00f, clairvoyance | GraphQL | O | L-I | - |
| CATS, RESTler, wapiti, commix, SSTImap | Heavier fuzzing and injection | O | I-X | - |
| sqlmap, nmap | SQL injection, service scan | U | X / I | licences claim wrappers are derivative works |
| AFL++, Jazzer, Atheris, `go test -fuzz` | Code fuzzing, needs harnesses | O | P | AFL++ AGPL |

No maintained open-source IAST exists. Nikto is left out (proprietary databases).

## recon

| Tool | Does | Set | Tier | Licence |
|---|---|---|---|---|
| subfinder, gau | Passive subdomains and URLs | D | P | - |
| BBOT (passive preset) | Broad OSINT and buckets | D | P | AGPL; block loud and invasive modules |
| httpx, dnsx, naabu, katana | Probing, ports, crawling | D | L-I | - |
| BadDNS, nuclei takeover templates | Subdomain takeover, detection only | D | L | BadDNS AGPL |
| S3Scanner | Buckets you own | O | L | - |
| subjack, dnsReaper | Second takeover engine, zone audit | O | L | dnsReaper AGPL |
| amass, theHarvester, puredns, shuffledns, gowitness, cloud_enum, dnsrecon, whatweb, wafw00f, dnstwist | Deeper recon | O | P-I | some GPL |

Tools that collect data about people are off by default.

## release

| Tool | Does | Set | Tier | Licence |
|---|---|---|---|---|
| Cosign | Sign, attest, verify | D (verify), O (sign) | P | keyless signing publishes signer identity |
| slsa-framework/verifier | Provenance | O | P | young; require signatures |
| vexctl | VEX statements | O | P | - |
| Kyverno | Admission gate | O | - | - |

## cloud and Kubernetes (read-only roles)

| Tool | Does | Set | Tier | Licence |
|---|---|---|---|---|
| Prowler | AWS, Azure, GCP posture and compliance | D | L | - |
| Kubescape | Kubernetes posture | D | L | - |
| Cloudsplaining | AWS IAM least privilege | D | L | - |
| kube-bench, Polaris, azqr | Node CIS, workload and Azure checks | O | L | - |
| Cartography + Neo4j | Asset graph and attack paths | O | L | graph is sensitive |
| CloudSploit, Cloud Custodian, Steampipe/Powerpipe, BloodHound + AzureHound | Extra coverage | O | L | several GPL/AGPL |

## operate (deployed agents, opt-in)

| Tool | Does | Set |
|---|---|---|
| Falco + Falcosidekick | Runtime detection | O |
| Tetragon, Tracee | eBPF events and enforcement | O |
| Suricata, Zeek, Chainsaw, plaso, Volatility 3, Sleuth Kit | Log, traffic and forensic analysis | O |
| DefectDojo, Dependency-Track | Aggregation servers | O |
| CISA KEV, EPSS, OSV (data) | Prioritisation | D |

## ai

| Tool | Does | Set | Tier | Notes |
|---|---|---|---|---|
| cisco mcp-scanner (YARA) | MCP servers | D | P | never start an untrusted server on the host |
| SkillSpector (`--no-llm`) | Agent skills | D | P | - |
| garak | LLM probing | D for `llm:` targets | I | costs tokens |
| promptfoo redteam, PyRIT | App and multi-turn red teaming | O | I | some generation is hosted |
| cisco skill-scanner, AI-Infra-Guard | Second engines | O | P | - |
| snyk agent-scan | MCP and skills | U | L | needs account; starts servers |

## pentest (off by default)

| Tool | Status |
|---|---|
| Strix | First choice. Telemetry off, budget capped, scoped network |
| Shannon | Optional, AGPL, never against production |
| PentAGI | Optional, runs as a server with an API |
| ARTEX | **Not included.** The original was withdrawn, forks have unclear provenance, and a backdoored image is reported |

Design ideas worth reimplementing: scope gate, approval gates, token budgets, findings tied to captured evidence.

## offensive (Kali-class, off by default, from the toolbox image)

| Area | Tools | Tier |
|---|---|---|
| Host and service audit | ssh-audit, sslscan, Lynis | L |
| SMB and AD | enum4linux-ng, bloodhound-ce-python, certipy-ad (`find`), ldeep | I |
| AD actions | NetExec, listed Impacket scripts | X |
| Passwords | John, hashcat, Hydra (AGPL), CeWL | X |
| Exploit lookup | searchsploit (lookup only) | P |
| Exploitation | Metasploit `search`, `info`, `check` only | X |
| Traffic | tshark, mitmproxy, bettercap (recon) | P-L |
| Wireless, Bluetooth, RFID, SDR | Kismet, aircrack-ng, BlueZ, Proxmark3, rtl_433 | P-X, needs hardware; transmit and deauth blocked |
| Mobile dynamic | Frida, objection, drozer | X, needs a device |
| Hardware | sigrok, OpenOCD, flashrom, can-utils | I-X, needs hardware |

The full list of about 150 entries is in `research/06-kali-wide.md`. On WSL2, Wi-Fi, Bluetooth and USB hardware need `usbipd-win`, and LAN layer-2 tools see only the virtual network.

## Excluded on purpose

Denial of service and stress tools, antivirus/EDR evasion and payload generators, phishing and rogue access points, command-and-control and persistence, tunnelling and pivoting, memory credential theft.

## Distribution (open-source project)

Saber's repo holds adapters and a toolbox Dockerfile, not scanner binaries or images. Users pull tools from upstream. Restricted tools stay user-installed. Before the first public release, check the licences of any rule pack or data file copied into the repo (including CC-BY-SA requirement data). Do not use "Kali" in image names.
