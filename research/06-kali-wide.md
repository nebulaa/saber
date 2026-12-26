# Saber research 06: wide tool catalogue (Kali and beyond)

Checked 2026-12-26. **No security tool was executed.** Not legal advice.

**Evidence**
- Package names, versions, metapackage contents and sizes: `kali-rolling` amd64 `Packages` index (Release dated 2026-12-25).
- Licences of Kali packages: `usr/share/doc/<pkg>/copyright` inside the `.deb` (summarised; many packages have mixed file-level licences). `u` = not checked.
- Output flags: **†** = flag string found in the packaged files (static grep, not run). No † = from memory/upstream knowledge, **unverified**. Every adapter needs a smoke test.
- Tiers, privileges and hardware needs are my judgement.

**Not repeated here** (see 01-05): SAST, SCA, secrets, IaC, container/image scanning, SBOM, signing, ZAP, nuclei, API fuzzing, wapiti, sqlmap flags, Nikto, ProjectDiscovery recon, ffuf, amass, nmap/TLS details, mobile static (MobSF), cloud/K8s posture, LLM security, pentest agents, reverse engineering, subdomain takeover, CI. Some appear below only as one-line pointers.

**Table key**
- Tier: **P** passive (offline or no traffic to target) · **L** light active · **I** intrusive · **X** exploit or credential: written authorization **and** per-run approval.
- Out: `JSON`, `XML`, `CSV` = machine-readable; `text` = parser needed; `GUI` = not usable headless.
- Lic: `-` = ordinary open source (MIT/BSD/Apache/GPL). Flagged: AGPL, non-commercial, proprietary, custom. Plain GPL is still a duty if you redistribute.
- HW/priv: `-` none · `raw` = CAP_NET_RAW · `admin` = NET_ADMIN and usually host network · `dev` = physical device · `priv` = device/root access to host disks or memory.

## 0. Recommendations

1. **Do not install metapackages in the product image.** Install an explicit package list with `--no-install-recommends`, split into several images. `kali-linux-headless` alone is about 6 GiB installed and pulls Empire, SET, mimikatz, PowerSploit and webshells, which Saber excludes.
2. **Ship a Dockerfile plus package list and build on the user's machine** by default. Publishing a prebuilt image makes you a redistributor (section 4).
3. **Saber enforces tier and scope, not the agent.** Wrap each tool in an adapter with an allowed-flag list. Never give the agent a free shell in the toolbox. Do not use Kali's `mcp-kali-server`, `hexstrike-ai` or `metasploitmcp` packages as that layer (I did not audit them; 04 covers HexStrike).
4. **Tier is a property of the invocation, not the tool** (`responder -A` vs poisoning, `netexec` enum vs `-x`, `nmap -sV` vs `--script exploit`).
5. **A good first wave** (headless, structured output, permissive or plain GPL): dnsrecon, ssh-audit, sslscan, whatweb, enum4linux-ng, certipy-ad, bloodhound-ce-python, tshark, suricata, volatility3, chainsaw, yara, sleuthkit, plaso, kube-bench.

## 1. Catalogue

### 1.1 Information gathering / OSINT

| Tool | Purpose | Lic | Out | Kali pkg | Tier | HW/priv |
|---|---|---|---|---|---|---|
| nmap | Port/service scan (see 02) | NPSL | XML | `nmap` | I | raw |
| masscan | Very fast port scan; rate must be capped | AGPL | JSON † `-oJ` | `masscan` | I | raw |
| rustscan | Fast TCP discovery | - (GPL-3) | greppable † | `rustscan` | I | - |
| arp-scan | L2 host discovery | - | text (`--format` †) | `arp-scan` | L | raw, same L2 |
| netdiscover | ARP discovery (passive mode exists) | - | text | `netdiscover` | P/L | raw |
| fping | Ping sweep | - | text | `fping` | L | raw |
| dnsrecon | DNS enumeration, zone transfer | - | JSON † `--json` | `dnsrecon` | L | - |
| dnsenum / fierce | DNS brute force | - | text/XML | `dnsenum` `fierce` | L | - |
| theHarvester | Emails/hosts from public sources. Collects personal data | - | JSON/XML † | `theharvester` | P | API keys |
| SpiderFoot | OSINT automation | - | JSON/CSV | `spiderfoot` | P (some modules L/I) | API keys |
| recon-ng | Modular OSINT | - | DB, report modules | `recon-ng` | P/L | - |
| sn0int | OSINT framework | - | JSON † | `sn0int` | P | - |
| sherlock | Username lookup. Personal data, scope it | - | CSV † | `sherlock` | P | - |
| metagoofil | Fetch public documents from a domain | - | files | `metagoofil` | L | - |
| exiftool | File metadata | - (Artistic/GPL) | JSON `-j` | `libimage-exiftool-perl` | P | - |
| whois | Registration data | - | text | `whois` | P | - |
| whatweb | Web technology fingerprint | - | JSON † `--log-json` | `whatweb` | L (aggression levels: I) | - |
| wafw00f | WAF detection | - | JSON † | `wafw00f` | L | - |
| gowitness | Screenshots of web hosts | - | JSON/SQLite | `gowitness` | L | Chromium |
| dnstwist | Look-alike domain monitoring | - (Apache) | JSON † | `dnstwist` | P (queries DNS) | - |
| urlcrazy | Same | **non-commercial for commercial services** | CSV/JSON | `urlcrazy` (non-free) | P | omit: use dnstwist |
| httpx, subfinder, naabu, assetfinder | see 02 | - | JSON | `httpx-toolkit` `subfinder` `naabu` `assetfinder` | P/L/I | - |

Note: the Kali binary for ProjectDiscovery httpx is `httpx-toolkit`.

### 1.2 Vulnerability analysis and host audit

| Tool | Purpose | Lic | Out | Kali pkg | Tier | HW/priv |
|---|---|---|---|---|---|---|
| Greenbone/OpenVAS | Network vulnerability scanner (02: skip for v1) | - (GPL) | XML via GMP | `gvm` | I | services, feeds, large |
| Lynis | Local hardening audit of a host | - (GPL-3) | `report.dat` † | `lynis` | P (on own host) | root on audited host |
| ssh-audit | SSH config and algorithm audit | - | JSON † `-j` | `ssh-audit` | L | - |
| sslscan | TLS config | - (GPL-3) | XML † | `sslscan` | L | - |
| testssl.sh / sslyze | see 02 | - / AGPL | JSON † | `testssl.sh` `sslyze` | L | - |
| ike-scan | IKE/IPsec VPN discovery | - (OpenSSL exc.) | text | `ike-scan` | L (PSK capture: X) | raw |
| onesixtyone | SNMP community guessing | - | text | `onesixtyone` | X | - |
| snmpcheck / snmpwalk | SNMP enumeration | - / u | text | `snmpcheck` `snmp` | L (needs community) | - |
| PEASS (linPEAS) | Local privesc enumeration; run on an owned host | - (GPL-2) | text (JSON converter upstream) | `peass` | I | copies script to target |
| unix-privesc-check | Same, older | - ("legal use only" clause) | text | `unix-privesc-check` | I | - |
| linux-exploit-suggester | Kernel CVE hints | - | text | `linux-exploit-suggester` | P/I | - |
| pspy | Watch processes without root | - | text | `pspy` | I | on target |

Scanners for protocol fuzzing (`spike`, `sfuzz`, `afl++`) are in `kali-tools-fuzzing`; network ones can crash services, so treat as X or leave out. AFL++ on your own code is P (see 02).

### 1.3 Web

| Tool | Purpose | Lic | Out | Kali pkg | Tier | HW/priv |
|---|---|---|---|---|---|---|
| ZAP, nuclei, wapiti, sqlmap, ffuf, dalfox, katana | see 02 | various | JSON etc. | `zaproxy` `nuclei` `wapiti` `sqlmap` `ffuf` `dalfox` `katana` | I/X | - |
| Nikto | Web server checks (02: not default) | **proprietary databases** | JSON † | `nikto` (non-free) | I | - |
| Burp Suite | Proxy/scanner | **proprietary** | GUI (headless needs paid edition, u) | `burpsuite` | I | do not ship |
| Caido CLI | Proxy | **proprietary** | API | `caido-cli` (non-free) | I | user-installed only |
| feroxbuster | Recursive content discovery | - | JSON † | `feroxbuster` | I | - |
| gobuster | Dir/DNS/vhost brute force | - | text † (no JSON seen) | `gobuster` | I | - |
| dirsearch / dirb / wfuzz | Same family, redundant | - | JSON/text | `dirsearch` `dirb` `wfuzz` | I | skip |
| WPScan | WordPress checks | **WPScan Public Source Licence: commercial use/bundling needs a licence** | JSON † | `wpscan` (non-free) | I (password attack: X) | API token; opt-in, user accepts licence |
| joomscan | Joomla checks | - (old) | text | `joomscan` | I | - |
| commix | Command injection exploitation | - (GPL-3) | text/log dir | `commix` | X | - |
| SSTImap | Template injection exploitation | - (GPL-3) | text | `sstimap` | X | - |
| XSSer | XSS testing | - | XML | `xsser` | X | skip: dalfox |
| davtest / cadaver | WebDAV upload checks | - | text | `davtest` `cadaver` | X (uploads files) | - |
| Arjun | Hidden parameter discovery | - (GPL-3; 02 says AGPL, recheck) | JSON | `arjun` | I | - |
| hakrawler / gospider | Crawlers | - | text/JSON | `hakrawler` `gospider` | L | skip: katana |

### 1.4 Database

| Tool | Purpose | Lic | Out | Kali pkg | Tier | HW/priv |
|---|---|---|---|---|---|---|
| sqlmap | SQL injection (see 02 licence trap) | **GPL-2 + custom terms** | files/API | `sqlmap` | X | - |
| ODAT | Oracle attack tool | - (LGPL) | text | `odat` (contrib) | X | Oracle client |
| mssqlpwner | MSSQL exploitation | - | text | `mssqlpwner` | X | - |
| oscanner / sidguesser / tnscmd10g / sqlninja / sqlsus / sqldict / jsql | Legacy | sqldict is **not open source** | text/GUI | same names | X | skip |
| mdbtools | Read Access files | u | CSV | `mdbtools` | P | - |
| Native clients | Authenticated config review with read-only account | - | CSV/JSON | `postgresql-client` `default-mysql-client` `redis-tools` `mongo-tools` | L | creds |

Native clients with Saber-written read-only queries are the safest database audit path.

### 1.5 Password and credential auditing (all X unless noted)

| Tool | Purpose | Lic | Out | Kali pkg | Tier | HW/priv |
|---|---|---|---|---|---|---|
| Hydra | Online login guessing | **AGPL** | JSON † `-b json` | `hydra` | X | lockout risk |
| Medusa / Ncrack | Same | - (Ncrack has Nmap exception terms) | text / XML † | `medusa` `ncrack` | X | skip |
| Patator / Legba / BruteSpray / Crowbar | Same family | - | text/varies | `patator` `legba` `brutespray` `crowbar` | X | pick one |
| Hashcat | Offline hash cracking | - (MIT) | outfile, `--machine-readable` | `hashcat` | X | GPU; poor in containers/WSL2 |
| John the Ripper | Offline cracking | - (GPL-2 with exceptions) | pot file/text | `john` | X | CPU ok |
| hashid / name-that-hash | Identify hash type | - | text / JSON | `hashid` `name-that-hash` | P | - |
| CeWL / crunch / rsmangler | Wordlist generation | - | text | `cewl` `crunch` `rsmangler` | L (CeWL crawls) / P | - |
| pipal | Password list statistics | CC-BY-SA/GPL | text | `pipal` | P (handles secrets) | - |
| fcrackzip / pdfcrack / ophcrack | File and LM/NT cracking | - | text | `fcrackzip` `pdfcrack` `ophcrack-cli` | X | - |
| Wordlists / SecLists | Data | GPL / MIT (u) | - | `wordlists` `seclists` | - | SecLists ~546 MB download |

Rules: recovered secrets never enter agent context or reports (store encrypted, report "weak: yes"). Require lockout-policy input and a rate cap for online guessing.

### 1.6 SMB / AD / Windows enumeration

| Tool | Purpose | Lic | Out | Kali pkg | Tier | HW/priv |
|---|---|---|---|---|---|---|
| enum4linux-ng | SMB/RPC enumeration | - (GPL-3) | JSON/YAML † `-oJ` | `enum4linux-ng` | I | - |
| enum4linux | Legacy | "legal use only" clause | text | `enum4linux` | I | skip |
| nbtscan | NetBIOS discovery | - | text | `nbtscan` | L | - |
| smbmap | Share permissions | - (GPL-3) | CSV † | `smbmap` | I (exec/upload flags: X) | creds |
| smbclient / rpcclient | Share and RPC access | - | text | `smbclient` `samba-common-bin` | L-X by command | - |
| NetExec | Multi-protocol AD assessment | - (BSD) | logs † + SQLite, no JSON found | `netexec` | X (spray, exec, dump) | - |
| CrackMapExec | Predecessor | - | text | `crackmapexec` | X | skip: NetExec |
| Impacket | Protocol toolkit (secretsdump, psexec...) | Apache-style, modified | text | `impacket-scripts` `python3-impacket` | X; expose only listed scripts | - |
| bloodhound-ce-python | AD graph collector | - (MIT) | JSON | `bloodhound-ce-python` | I | domain creds |
| BloodHound CE | Graph analysis server | - (Apache) | API | `bloodhound` | P | Neo4j/Postgres |
| SharpHound / AzureHound | Windows / Entra collectors | - (GPL-3) | JSON | `sharphound` `azurehound` | I | SharpHound runs on Windows |
| Certipy | AD CS audit | - (MIT) | JSON † | `certipy-ad` | `find`: I; rest: X | creds |
| bloodyAD | LDAP query/modify | - | JSON † | `bloodyad` | read: I; write: X | creds |
| ldeep / ldapsearch / ldapdomaindump | LDAP dump | - | JSON/LDIF/HTML | `ldeep` `ldap-utils` `python3-ldapdomaindump` | I | creds |
| Snaffler-ng | Find secrets on shares | - (Apache) | text | `snaffler-ng` | X (reads sensitive data) | creds |
| Responder | `-A` analyse mode: observe LLMNR/NBT-NS. Poisoning captures hashes | - (GPL-3) | logs | `responder` | `-A`: L; poisoning: X | admin, same L2 |
| mitm6 / Coercer / krbrelayx | Relay and coercion | - | text | `mitm6` `coercer` `krbrelayx` | X | admin; not in default image |
| evil-winrm | WinRM shell | - (LGPL) | interactive | `evil-winrm` | X | interactive; leave out |
| Kerberoast tools | Ticket audit | - | text | `kerberoast` (or Impacket) | X | creds |
| kerbrute *(not in Kali)* | Kerberos user enum/spray | Apache | text | upstream release (last 2019) | X | lockout risk; NetExec covers it |
| adidnsdump, pre2k *(not in Kali)* | AD DNS dump; pre-2000 computer accounts | MIT | CSV / text | pipx | I / X | creds |

### 1.7 Network services and VoIP

| Tool | Purpose | Lic | Out | Kali pkg | Tier | HW/priv |
|---|---|---|---|---|---|---|
| Ncat / netcat / socat | Banner check, connectivity | NPSL (ncat) / - | text | `ncat` `netcat-traditional` `socat` | L | adapter must block listen/exec modes |
| swaks | SMTP testing (relay checks) | custom free (u) | text | `swaks` | I (sends mail) | - |
| smtp-user-enum | SMTP user enumeration | - | text | `smtp-user-enum` | I | - |
| braa | Mass SNMP | - | text | `braa` | I | - |
| SIPVicious | SIP discovery and auth audit | - (GPL-3) | text | `sipvicious` | scan I; crack X | - |
| SIPp | SIP traffic/scenario testing | BSD-style | CSV | `sipp` | I (load tool; cap rate) | - |
| thc-ipv6 | IPv6 assessment | **AGPL** | text | `thc-ipv6` | X; many tools are DoS, allow-list only | raw |
| Yersinia | L2 protocol attacks | u | text/ncurses | `yersinia` | X; disruptive, leave out | admin |
| proxychains4 / sslh | Proxy plumbing | - | - | `proxychains4` `sslh` | - | not an agent tool |

### 1.8 Sniffing, traffic and MITM analysis

| Tool | Purpose | Lic | Out | Kali pkg | Tier | HW/priv |
|---|---|---|---|---|---|---|
| tshark | Capture and decode | - (GPL-2) | JSON `-T json/ek` | `tshark` | P on pcap; live capture: L | raw+admin for live |
| tcpdump | Capture | - (BSD) | pcap | `tcpdump` | L | raw |
| Zeek | Network metadata logs | - (BSD) | JSON logs | `zeek` (**5.1.1 in Kali, very old**; use upstream image) | P | - |
| Suricata | IDS on pcap/live | - (GPL-2) | `eve.json` | `suricata` | P | raw for live |
| Snort 3 | IDS | GPL-2 | JSON/text | `snort` | P | rules licensed separately (u) |
| Arkime | Indexed full capture | Apache (u) | API | `arkime` | P | OpenSearch; skip v1 |
| ngrep / tcpflow | Pattern search, stream reassembly | - | text / files | `ngrep` `tcpflow` | P on pcap | - |
| p0f | Passive OS fingerprint | - (LGPL) | text | `p0f` | P | raw |
| Above | Passive L2 weakness finder | - (MIT) | text | `above` | P | raw |
| Scapy | Packet crafting | - (GPL-2) | Python | `python3-scapy` | X; no free scripting by agent | raw |
| mitmproxy (mitmdump) | Intercepting proxy for your own app | - (MIT) | flows/HAR | `mitmproxy` | L with own client; on others: X | - |
| bettercap | ARP/DNS/BLE/Wi-Fi recon and MITM | - (GPL-3) | REST API/JSON events | `bettercap` | recon L; spoofing X | admin |
| Ettercap / dsniff | MITM, credential sniffing | - | text | `ettercap-text-only` `dsniff` | X | admin |
| BruteShark | Extract credentials from pcap | - (GPL-3) | files | `bruteshark` (contrib) | P traffic, X data | - |

### 1.9 Wireless (802.11)

| Tool | Purpose | Lic | Out | Kali pkg | Tier | HW/priv |
|---|---|---|---|---|---|---|
| Kismet | Passive wireless discovery | - (GPL-2) | JSON API, kismetdb, pcapng | `kismet` | P (receive only; check local law) | dev, admin |
| aircrack-ng suite | Capture, key audit (injection/deauth) | - (GPL-2) | CSV/pcap | `aircrack-ng` | airodump L; crack X; deauth: **block** | dev, monitor mode |
| hcxdumptool / hcxtools | PMKID/handshake capture and conversion | - (MIT / mixed) | pcapng, hashcat format | `hcxdumptool` `hcxtools` | X / conversion P | dev |
| Reaver / Bully / cowpatty | WPS and PSK guessing | - | text | `reaver` `bully` `cowpatty` | X | dev |
| Wifite | Automates the above | - (GPL-2) | text | `wifite` | X | skip: too autonomous |

### 1.10 Bluetooth, RFID/NFC, SDR

| Tool | Purpose | Lic | Out | Kali pkg | Tier | HW/priv |
|---|---|---|---|---|---|---|
| BlueZ (`bluetoothctl`, `btmon`) | BT/BLE discovery | - | text/btsnoop | `bluez` | L | adapter, host BT stack |
| bluelog / redfang / Blue Hydra | BT discovery | - | text/SQLite | `bluelog` `redfang` `blue-hydra` | L | dev; old |
| Ubertooth / crackle | BLE sniffing / pairing crack | - | pcap | `ubertooth` `crackle` | P capture; X crack | dev |
| Proxmark3 | RFID audit; cloning | - (GPL-3) | text/dump files | `proxmark3` | read L; write/clone X | dev (USB serial) |
| libnfc, mfoc, mfcuk | NFC read, MIFARE key recovery | - | text/dump | `libnfc-bin` `mfoc` `mfcuk` | X | dev |
| rtl-sdr / rtl_433 | Receive and decode ISM sensors | - (GPL-2) | JSON † `-F json` | `rtl-sdr` `rtl-433` | P (intercept law applies) | dev |
| GNU Radio / gqrx / inspectrum / multimon-ng / kalibrate | Signal analysis | - (GPL-3) | GUI / text | `gnuradio` `gqrx-sdr` `inspectrum` `multimon-ng` `kalibrate-rtl` | P | dev, mostly interactive |
| HackRF / UHD tools | SDR **transmit** capable | - | files | `hackrf` `uhd-host` | RX P; TX X, **block TX** | dev |

### 1.11 Hardware / IoT / firmware

| Tool | Purpose | Lic | Out | Kali pkg | Tier | HW/priv |
|---|---|---|---|---|---|---|
| binwalk v3 | Firmware signature scan/extract | - (MIT) | JSON † `--log` | `binwalk3` | P | hostile input: sandbox |
| unblob | Firmware extraction | - (MIT, mixed) | JSON † `--report` | `unblob` | P | same |
| firmware-mod-kit | Unpack/repack | - | files | `firmware-mod-kit` | P | old |
| flashrom | Read/write SPI flash | - (GPL-2) | binary | `flashrom` | read I; write X | dev, priv |
| OpenOCD | JTAG/SWD debug | - (GPL-2) | text/TCL | `openocd` | X | dev |
| sigrok-cli | Logic analyser capture | - (GPL-3) | CSV/VCD etc. | `sigrok-cli` | P | dev |
| minicom / i2c-tools | Serial and I2C access | - | text | `minicom` `i2c-tools` | I | dev |
| can-utils | CAN bus | - (GPL-2/BSD) | log | `can-utils` | dump P; send X (safety risk) | CAN interface |
| RouterSploit | Embedded exploit framework (check mode) | - (BSD) | text | `routersploit` | X | unmaintained (u) |
| QEMU user | Emulate firmware binaries | GPL (u) | - | `qemu-user` | P | sandbox |

### 1.12 Exploitation frameworks

| Tool | Purpose | Lic | Out | Kali pkg | Tier | HW/priv |
|---|---|---|---|---|---|---|
| Metasploit | Module framework | - (BSD-3, upstream `COPYING`; bundled parts vary) | RPC (MessagePack/JSON), DB export | `metasploit-framework` (~259 MB download) | X; `check` still X | own image |
| Exploit-DB / searchsploit | Offline exploit lookup by CVE/product | - (GPL-2+) | JSON `--json` | `exploitdb` | **P lookup**; running code X | agent must not execute fetched PoCs |
| pocsuite3 | PoC verification framework | - (GPL-2) | JSON/text | `pocsuite3` | X | - |
| AutoRecon | Chains recon tools | - (GPL-3) | files | `autorecon` | I (runs brute force by default, u) | skip: Saber orchestrates |

**Metasploit check mode design**
- RPC `module.check(type, name, opts)` exists in upstream `rpc_module.rb` (verified in source). It errors with "Unsupported" when the module has no `check`; results come back asynchronously (`module.results`).
- `check` is **not guaranteed harmless**: the module author decides what it sends. Keep it X.
- Adapter exposes only `search`, `info`, `check`. Block `run`/`exploit`, all payload, session and post modules, and `auxiliary/dos/*`. RPC itself does not restrict this, so bind it to localhost inside the container.
- Armitage is a GUI; skip.

### 1.13 Forensics

| Tool | Purpose | Lic | Out | Kali pkg | Tier | HW/priv |
|---|---|---|---|---|---|---|
| Sleuth Kit | Filesystem analysis of images | CPL/IBM and others | text/bodyfile | `sleuthkit` | P | - |
| Autopsy | GUI (Kali ships the old 2.x web UI) | GPL-2 | GUI | `autopsy` | P | skip |
| plaso (log2timeline) | Super-timeline | - (Apache) | JSON/CSV via `psort` | `plaso` | P | heavy |
| bulk_extractor | Carve artefacts from images (finds PII) | GPL-3 + mixed | text feature files | `bulk-extractor` (non-free) | P | - |
| foremost / scalpel / testdisk / photorec | File carving/recovery | - | files | `foremost` `scalpel` `testdisk` | P | write only to copies |
| ewf-tools / afflib | E01/AFF images | - (LGPL/mixed) | text | `ewf-tools` `afflib-tools` | P | - |
| dc3dd / dcfldd / guymager | Disk imaging with hashing | - | image + log | `dc3dd` `dcfldd` `guymager` | I (evidence handling) | priv; wrong `of=` destroys data |
| RegRipper | Windows registry | - (MIT) | text | `regripper` | P | - |
| oletools / pdfid | Malicious document triage | - (BSD) | JSON † | `oletools` `pdfid` | P | hostile input |
| ssdeep / hashdeep | Fuzzy and set hashing | - | CSV | `ssdeep` `hashdeep` | P | - |
| dumpzilla | Firefox artefacts | - | text/JSON | `dumpzilla` | P | old |
| stegseek / steghide / stegcracker | Stego recovery | - | files | same names | P/X (cracking) | CTF use |
| Volatility 3 *(not in Kali)* | Memory analysis | **Volatility Software License 1.0** (source-sharing terms) | JSON `-r json` | pipx `volatility3` | P | symbol files |
| regipy, evtx_dump *(not in Kali)* | Registry and EVTX parsing | MIT / Apache | JSON | pipx / release binary (`python3-evtx` is in Kali) | P | - |
| AVML *(not in Kali)* | Linux memory acquisition | MIT | LiME image | release binary | I | priv, on target host |
| capa *(not in Kali)* | Capability detection in binaries (also see 05) | Apache | JSON | release binary | P | - |

### 1.14 Incident response and detection

| Tool | Purpose | Lic | Out | Kali pkg | Tier | HW/priv |
|---|---|---|---|---|---|---|
| Chainsaw | Sigma hunting over EVTX | GPL-3 | JSON † `--json` | `chainsaw` | P | bring Sigma rules |
| Hayabusa *(not in Kali)* | EVTX timeline and detection | upstream LICENSE is **RPL-1.5** (strong reciprocal) as fetched; verify | JSON/CSV | release binary | P | rules licensed separately (u) |
| sigma-cli | Convert Sigma rules to SIEM queries | LGPL | text/JSON | `sigma-cli` | P | SigmaHQ rules under DRL 1.1 (u) |
| YARA / YARA-X | Pattern scanning | BSD | text / JSON (YARA-X, not in Kali) | `yara` | P | check each rule set's licence |
| Velociraptor *(not in Kali)* | Endpoint collection and hunting | **AGPL** | JSON/CSV | release binary | I | Has remote exec: use **offline collector** only, not the server |
| osquery *(not in Kali)* | Query host state as SQL | Apache or GPL-2 | JSON `--json` | upstream apt/release | P on own host | root for some tables |
| ClamAV | Malware scan | GPL-2 | text | `clamav` | P | signature download |
| rkhunter / chkrootkit / unhide | Rootkit checks | - | text | same names | P | run on host, **meaningless inside a toolbox container** |
| Timesketch *(not in Kali)* | Timeline collaboration | Apache | API | upstream compose | P | server stack; later |
| forensic-artifacts | Artefact definitions | Apache | YAML | `forensic-artifacts` | P | - |

### 1.15 Reporting and finding management

| Tool | Purpose | Lic | Out | Kali pkg | Tier | HW/priv |
|---|---|---|---|---|---|---|
| Faraday (server/CLI) | Aggregate findings | GPL-3 | JSON API | `faraday` `faraday-cli` | P | database |
| DefectDojo | Aggregation (03 covers) | BSD | API | `defectdojo` | P | use upstream deployment |
| Dradis | Report collaboration | u | web | `dradis` | P | skip |
| pandoc | Markdown to DOCX/PDF | GPL-2+ | files | `pandoc` | P | PDF engine extra |
| CherryTree / recordmydesktop / Maltego | GUI (Maltego proprietary) | - | GUI | - | P | skip |

Saber should own the findings schema (SARIF/OCSF, see 03) and render reports itself.

### 1.16 Cloud / container (beyond 03)

| Tool | Purpose | Lic | Out | Kali pkg | Tier | HW/priv |
|---|---|---|---|---|---|---|
| Pacu | AWS exploitation framework | BSD | text/JSON session data | `pacu` | X | cloud creds |
| cloud_enum / CloudBrute | Guess public buckets by name | - | text/JSON | `cloud-enum` `cloudbrute` | I (can hit third parties' assets) | - |
| S3Scanner | Bucket permission check | MIT | JSON (u) | `s3scanner` | L; only owned names | - |
| Peirates | K8s pentest from a pod | GPL-2 | interactive | `peirates` | X | leave out |
| kube-bench *(not in Kali)* | CIS Kubernetes benchmark | Apache | JSON | upstream image | P | host mounts |
| kubescape *(not in Kali)* | K8s posture | Apache | JSON/SARIF | upstream | L | kubeconfig |
| dive *(not in Kali)* | Image layer review | MIT | JSON `--json` | release | P | - |
| trivy, syft, grype, cosign | see 03 | Apache | JSON | present in Kali | P | **prefer upstream digest-pinned images** (Trivy compromise, 03) |

### 1.17 Mobile (dynamic; static covered in 02/05)

| Tool | Purpose | Lic | Out | Kali pkg | Tier | HW/priv |
|---|---|---|---|---|---|---|
| adb | Android device access | Apache | text | `adb` | I | device/emulator |
| apktool, jadx, dex2jar | Unpack/decompile (see 05) | Apache | files | `apktool` `jadx` `dex2jar` | P | - |
| Quark-Engine | APK behaviour scoring | GPL-3 | JSON † | `quark-engine` | P | - |
| APKLeaks *(not in Kali)* | Secrets/URLs in APK | Apache (stale 2025) | JSON | pipx | P | - |
| Frida *(not in Kali)* | Dynamic instrumentation | wxWindows 3.1 | JS/JSON | pipx `frida-tools` | X | device; no free-form scripts from agent |
| objection *(not in Kali)* | Runtime app testing over Frida | GPL-3 | text | pipx | X | device |
| drozer *(not in Kali)* | Android IPC testing | BSD-3 | text | pipx/release | X | device + agent app |
| libimobiledevice / ideviceinstaller | iOS device access | LGPL/GPL | text/plist | `libimobiledevice-utils` `ideviceinstaller` | I | device; usbmuxd |

## 2. Excluded categories

| Category | Examples | Reason |
|---|---|---|
| Denial of service / stress | slowhttptest, thc-ssl-dos, t50, dhcpig, siege, rtpflood, inviteflood, iaxflood, mdk3/mdk4, hping3 flood use, `thc-ipv6` flooders, MSF `auxiliary/dos` | Damages availability; no finding worth the risk under agent control |
| AV/EDR evasion and payload generation | veil, shellter, hyperion, donut, unicorn, msfpc | Purpose is to get past defences |
| Phishing / social engineering / rogue AP | set, gophish, evilginx2, beef-xss, fluxion, wifiphisher, airgeddon, hostapd-mana, eaphammer | Targets people and captures their credentials |
| C2, persistence, backdoors | Empire, Starkiller, Sliver, Havoc, Merlin, Koadic, weevely, webshells, webacoo, sbd, dbd, cymothoa | Leaves durable remote control on targets |
| Tunnelling / pivoting (post-exploitation) | chisel, ligolo-ng, iodine, dns2tcp, ptunnel | Bypasses network scope enforcement |
| Memory credential theft / Windows attack binaries | mimikatz, PowerSploit, nishang, `windows-binaries` | Post-compromise tooling, not assessment |

Metapackages to avoid because they pull excluded tools: `kali-linux-headless`, `-default`, `-large`, `-everything`, `kali-tools-exploitation` (beef-xss, set), `-social-engineering`, `-post-exploitation`, `-windows-resources`, `-web` (beef-xss, webshells, weevely), `-vulnerability` (DoS tools), `-voip` (flooders).

## 3. Docker toolbox

### 3.1 Base images (Docker Hub, checked today)
| Image | Content | Cadence |
|---|---|---|
| `kalilinux/kali-rolling` | minimal, no tools, ~54 MB compressed | weekly |
| `kalilinux/kali-last-release` | `kali-last-snapshot` suite | quarterly |
| `kali-dev`, `kali-experimental`, `kali-bleeding-edge` | testing | do not use |

`kali-rolling:latest` index digest on 2026-12-20 push: `sha256:cfd1eff8ffa42665ba7f0d3aa34669f9d9e76cecddc8b01ab0c1117c8f6c6a30` (amd64 manifest `sha256:8613263b81bb71916fb299ee73fe981c689705984722bc3a37f7b31eae5a73f9`; arm64 also published). Kali's docs describe no image signatures (I found none; unverified).

### 3.2 Metapackage sizes (computed from the index, no Recommends; over the whole closure, before base-image overlap, approximate)
| Metapackage | Installed | With Recommends |
|---|---|---|
| kali-linux-headless | 6.1 GiB | 8.4 |
| kali-linux-default | 7.5 | 11.9 |
| kali-linux-large | 16.8 | 21.2 |
| kali-linux-everything | 34.1 | 40.6 |
| kali-tools-information-gathering / web / passwords | 4.4 / 7.3 / 5.6 | 7.4 / 9.2 / 6.8 |
| kali-tools-forensics / wireless / sniffing-spoofing | 4.1 / 2.5 / 1.3 | 5.3 / 8.3 / 1.8 |

Other metapackages: `kali-tools-{database, vulnerability, exploitation, reporting, respond, identify, protect, detect, recover, fuzzing, hardware, sdr, rfid, bluetooth, 802-11, voip, reverse-engineering, crypto-stego, gpu, top10}`.

### 3.3 Layout and build
Suggested images: `saber-net`, `saber-web`, `saber-ad`, `saber-creds`, `saber-forensics` (run with `--network=none`), `saber-msf`, `saber-hw` (opt-in).

```dockerfile
FROM kalilinux/kali-rolling@sha256:cfd1eff8ffa42665ba7f0d3aa34669f9d9e76cecddc8b01ab0c1117c8f6c6a30
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      dnsrecon nmap ssh-audit sslscan whatweb wafw00f enum4linux-ng \
 && dpkg-query -W -f='${Package}=${Version}\n' > /opt/saber/manifest.txt \
 && rm -rf /var/lib/apt/lists/*
RUN useradd -m saber
USER saber
```
(Add `mkdir -p /opt/saber` before writing the manifest. Untested.)

Some tools need data or helpers that are only Recommends; test each after `--no-install-recommends`.

**Pinning:** a base digest does **not** pin packages. `kali-rolling` moves continuously and I found no dated snapshot archive service (no `snapshot.kali.org`), so old `pkg=version` pins will stop resolving (inference). So:
- the reproducible artefact is the **built image digest**, plus its SBOM and `manifest.txt`;
- rebuild on a schedule, smoke-test, then move the digest; keep previous digests for rollback;
- for true rebuilds, mirror the needed `.deb` and source packages yourself.

Verify apt with the shipped `kali-archive-keyring`; never `trusted=yes`.

**Run profile:** `--rm --read-only --cap-drop=ALL --security-opt no-new-privileges --pids-limit --memory`, non-root, one writable `/out`. Add `--cap-add NET_RAW` (and `NET_ADMIN`) only per tool. Never `--privileged` or mount the Docker socket. `no-new-privileges` disables file capabilities for non-root users, so raw-socket tools need root inside the container or ambient capabilities: test. Kali's nmap is reported to fail with "Operation not permitted" without `NET_ADMIN` because of file capabilities (unverified). Enforce egress scope **outside** the container (network namespace firewall / allow-list proxy).

### 3.4 Redistribution and licence caveats
- **Publishing an image = distributing every package in it.** GPL/AGPL/LGPL need corresponding source (or a valid offer) for the exact versions. Because rolling deletes old versions, archive sources at build time.
- **Do not publish** images containing: `nmap`/`ncat` (NPSL; 02), `wpscan` (commercial bundling restricted), `nikto` (proprietary databases), `burpsuite`, `caido-cli`, `urlcrazy`, `sqldict`. Get legal review for `sqlmap`. Also review anything from `non-free`, `contrib`, `non-free-firmware`. Kali's open source policy says to review each Kali-specific non-free package before putting it in a derivative.
- AGPL packages here: masscan, hydra, sslyze, thc-ipv6 (and upstream Velociraptor). Running unmodified as a subprocess is normally fine; modifying and serving over a network triggers source duties.
- **Trademark:** "Kali Linux" is OffSec's mark. Name images `saber-*`, say "based on Kali Linux" descriptively, use no dragon logo, imply no endorsement.
- Rule sets and wordlists (Sigma, YARA, Snort, SecLists) carry their own licences.
- A local build on the user's machine avoids most redistribution duties, but not use restrictions (WPScan commercial use).

## 4. What does not work in containers / WSL2

A container uses the host kernel. It can hold the userspace tool but not the driver.

| Thing | Linux Docker host | WSL2 (incl. Docker Desktop) |
|---|---|---|
| Wi-Fi monitor mode / injection | Needs host driver; `--net=host --cap-add NET_ADMIN,NET_RAW` or move the phy into the container netns | Laptop's internal Wi-Fi is not exposed. Needs a USB adapter attached with `usbipd-win` |
| Bluetooth | Needs host adapter and BlueZ access (`--net=host`, D-Bus) | USB adapter via usbipd only; reliability unverified |
| RFID/SDR/serial/JTAG | `--device` passthrough, udev rules on host | usbipd first, then `--device`; timing-sensitive SDR over USB/IP may drop samples (unverified) |
| LAN L2 tools (arp-scan, netdiscover, Responder, mitm6, bettercap) | `--net=host` | Default WSL2 networking is NAT: you see the virtual subnet, not the LAN. Mirrored mode may help (unverified for L2). Docker Desktop host networking is not the physical LAN |
| GPU cracking | NVIDIA container toolkit | CUDA passthrough exists; others limited (unverified) |
| Disk imaging / memory capture | `priv`; live memory of the host from a container is not a supported path | Sees WSL VM disks/RAM, **not Windows** |
| Rootkit checks, Lynis | Only meaningful run on the host being audited | Audits the WSL VM, not Windows |
| systemd services (GVM, PostgreSQL) | Run processes directly or use compose | same |
| GUI tools | Excluded from agent use | WSLg possible, irrelevant |
| Android emulator | needs `/dev/kvm` | nested virtualisation dependent (unverified) |
| Windows collectors (SharpHound) | cannot run | run natively on Windows |

**Local observation** (`/proc/config.gz`, WSL kernel 6.18.58.1, not exercised): `CFG80211=m`, `MAC80211=m`, `MT76x2U=m`, `RTW88_USB=m`, `BT=m`, `BT_HCIBTUSB=m`, `USBIP_VHCI_HCD=m`, `USB_SERIAL=m`, `USB_ACM=m`, `CAN=m`; `NFC`, `SPI`, `VFIO` not set; no `/dev/bus/usb` with nothing attached. So the common claim that stock WSL2 has no 802.11 stack is outdated for this kernel, but only some USB chipsets are covered (`ATH9K_HTC` and `RT2800USB` did not show as enabled); others need a custom kernel. Firmware loading is untested.

Saber should probe at runtime (`saber doctor`: capabilities, interfaces, devices, WSL detection) and report "unavailable here" instead of letting the agent retry.

## 5. Open items (unverified)
- Run a smoke test of every adapter's flags and output; all non-† formats are unconfirmed.
- Licences not read: zaproxy, Burp (known proprietary), SecLists, jadx, QEMU, Arkime, Dradis, yersinia, mdbtools, snmp, swaks.
- Hayabusa, Volatility and rule-set licences need legal reading.
- arm64 availability per package (only amd64 index read).
- Upstream maintenance status of most Kali-packaged tools was not checked; a Kali package can lag or be abandoned.

## Sources
- http://http.kali.org/kali/dists/kali-rolling/ (Release, Packages, `.deb` copyright files)
- https://hub.docker.com/u/kalilinux and Hub tags API
- https://www.kali.org/docs/containers/official-kalilinux-docker-images/
- https://www.kali.org/docs/policy/kali-linux-open-source-policy/ and /trademark/
- https://www.kali.org/docs/general-use/kali-branches/
- https://learn.microsoft.com/en-us/windows/wsl/connect-usb , https://github.com/dorssel/usbipd-win
- https://github.com/microsoft/WSL2-Linux-Kernel
- https://github.com/rapid7/metasploit-framework (`rpc_module.rb`, `COPYING`); https://github.com/nmap/nmap/blob/master/LICENSE
- GitHub API / raw LICENSE files for: volatility3, hayabusa, velociraptor, frida, drozer, osquery, objection, chainsaw, kube-bench, kubescape, dive, apkleaks, yara-x, capa, avml, kerbrute, adidnsdump, pre2k, timesketch, evtx, regipy
