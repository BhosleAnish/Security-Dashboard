# Wazuh SIEM Deployment: Cutting Malicious Traffic to Production App Servers by ~90%

**Anish Bhosle | Blue team / SIEM engineering | Wazuh 4.9.2 | 3 Linux VPS hosts, 2 production web apps**

---

**Status:** In production. Active response is live and was tested against deliberate triggers and real attacks.
**Sanitized:** organization names, hostnames, IP addresses, allowlisted addresses and contact details are omitted or generalized throughout.
**PDF version:** [wazuh-siem-deployment-report.pdf](./wazuh-siem-deployment-report.pdf)

---

## Summary

| | Before | After |
|---|---|---|
| Malicious requests reaching the app servers per day | ~2,000 | **150 to 200** |
| Reduction | | **~90%** |
| Log review | None; logs sat on each server | Central dashboard |
| Alerting | None | Email for alerts at level 10 and above |
| Response to repeat offenders | None | Automatic block at the host firewall |

Two production web applications were taking a steady stream of scanners, bots and brute-force attempts. Nobody was watching the logs and nothing stopped repeat offenders. I designed and deployed a self-hosted Wazuh SIEM that collects web and auth logs from both servers, detects hostile behaviour with custom rules, and blocks the source at the host firewall automatically. Hostile traffic reaching the app servers fell from about 2,000 requests a day to 150 to 200, and the team now gets an email when something serious happens.

---

## 1. Why I deployed it

Both applications sat behind a CDN proxy and WAF, but their origin servers could also be reached directly from the internet. That gap meant:

- **Constant automated probing.** Access logs showed bots requesting secrets and config files such as `.env`, `wp-config.php`, `.aws/credentials` and `id_rsa`, plus SSH password guessing.
- **No visibility.** Logs lived on each server, nobody reviewed them, and nothing alerted if a probe ever succeeded.
- **No response.** A scanner could hit the same server thousands of times with no consequence.
- **Wasted capacity and real risk.** Every hostile request costs CPU on small servers, and one successful file grab would leak credentials.

The goal was to cut malicious traffic reaching the app servers and give the team one place to see and investigate attacks.

**Why Wazuh:** it is open source, so there is no licence cost for a small team. It combines log analysis, intrusion detection and active response in one product, and it runs on a modest VPS.

---

## 2. Architecture

![Architecture: internet traffic reaches two app servers through the CDN or directly. Wazuh agents ship events to the manager, which sends block commands back.](./architecture.svg)

Three Linux VPS hosts:

| Host | Role |
|---|---|
| App server A | Nginx, Ubuntu 22.04, Wazuh agent |
| App server B | Apache, Ubuntu 24.04, Docker, Wazuh agent |
| Wazuh host | Manager (`analysisd`, active response), indexer (OpenSearch), dashboard, Filebeat |

Agents talk to the manager over TCP 1514 (events) and 1515 (enrolment). The dashboard is served over HTTPS.

### How a malicious request is handled, end to end

1. A scanner requests `/.env` on an app server, either through the CDN or straight to the origin IP.
2. Nginx (`realip`) or Apache (`mod_remoteip`) restores the real client IP, so the log line shows the attacker and not a CDN edge node.
3. The Wazuh agent ships the log line to the manager over TCP 1514.
4. `analysisd` decodes it and matches custom rule **100005** (sensitive-file probe, level 7).
5. The manager sends an active-response command back to that agent, which runs `firewall-drop` and blocks the IP for 15 minutes.
6. The alert is written to `alerts.json`, shipped by Filebeat to the indexer, and shown on the dashboard for investigation.

---

## 3. What I built

### 3.1 Real client IP restoration

Without this, every request through the CDN logs the CDN edge's IP. Blocking that would cut off legitimate users, and investigations would point at the CDN. Both web servers were configured to trust the client-IP header **only** when the request comes from the CDN's published ranges, so a direct attacker cannot spoof it.

Nginx (simplified):

```nginx
# Repeat for each published CDN range
set_real_ip_from  <cdn-range>;
real_ip_header    <cdn-client-ip-header>;
```

Apache (simplified):

```apache
RemoteIPHeader         <cdn-client-ip-header>
RemoteIPTrustedProxy   <cdn-range> <cdn-range> ...
```

The Apache `LogFormat` was also switched from `%h` to `%a`, so the restored address is what gets logged.

### 3.2 Custom detection and response rules

The rules live in `local_rules.xml` in their own ID range (100001 and up), so they never collide with Wazuh's built-in rules.

| Rule | Level | Detects | Response | Status |
|---|---|---|---|---|
| 100005 | 7 | Sensitive-file probe: URL matches `.env`, `wp-config.php`, `.aws/credentials`, private keys and similar | Block 15 min | Live and tested |
| 100001 | 10 | SSH brute force: 6 failed logins in 120 s from one source | Block 1 h, email | See [limitations](#6-limitations-and-next-steps) |
| 100007, 100008 | 12 | Sensitive file actually served (probe returned HTTP 200) | Email, **no block** | Live |
| 100006 | 8 | Scraping: over 200 requests in 60 s from one source | Alert only | Live |

The structure of the rules, simplified and with the full path list shortened:

```xml
<group name="local,web,attack,">
  <!-- Sensitive-file probe -->
  <rule id="100005" level="7">
    <if_sid>31100</if_sid>
    <url type="pcre2">(?i)/(\.env|wp-config\.php|\.aws/credentials|id_rsa|\.git/config)</url>
    <description>Sensitive file probe: $(url)</description>
  </rule>

  <!-- The same probe, but the server answered 200: possible leak -->
  <rule id="100007" level="12">
    <if_sid>100005</if_sid>
    <id>^200</id>
    <description>Sensitive file served with HTTP 200: investigate</description>
  </rule>
</group>

<group name="local,sshd,authentication_failures,">
  <rule id="100001" level="10" frequency="6" timeframe="120">
    <if_matched_sid>5716</if_matched_sid>
    <same_source_ip />
    <description>SSH brute force from $(srcip)</description>
  </rule>
</group>
```

Active response on the manager (simplified):

```xml
<active-response>
  <command>firewall-drop</command>
  <location>local</location>
  <rules_id>100005</rules_id>
  <timeout>900</timeout>
</active-response>

<active-response>
  <command>firewall-drop</command>
  <location>local</location>
  <rules_id>100001</rules_id>
  <timeout>3600</timeout>
</active-response>
```

### 3.3 Design decisions

- **Block the probe, page on the success.** Probes are frequent and low risk, so they are blocked silently. A probe that returns HTTP 200 means a file may have leaked. That needs a person to investigate, not just a firewall rule, so it emails the team instead of blocking.
- **Short block windows.** 15 minutes is enough to break a scanner's run without permanently locking out a shared or recycled IP.
- **Never-block allowlist.** Team and office IPs, both app servers, the manager and the CDN's published ranges are in `<white_list>`, so active response cannot lock out its own users or cut off the CDN.
- **Email threshold at level 10.** Only alerts that need action reach the inbox, so the team does not learn to ignore them.
- **Own rule ID range.** Custom rules start at 100001, so Wazuh upgrades cannot overwrite or clash with them.

### 3.4 Other capabilities configured

**Visibility**
- Central dashboard over HTTPS
- Email alerting through an authenticated SMTP relay
- Docker event monitoring on app server B

**Hardening and posture**
- CIS benchmark (SCA) policies for both Ubuntu 22.04 and 24.04 agents
- Vulnerability detection with a tuned feed interval
- VirusTotal integration for file and IP reputation
- Key-only SSH on one app server

---

## 4. How I did it: problems I solved during deployment

A test install on a local VM worked first time. A small production VPS (2 vCPU, 7.8 GB RAM, shared with other workloads) was a different story:

| # | Problem | Root cause | Fix |
|---|---|---|---|
| 1 | Installer pulled a newer release than the tested one, which then failed with an API user bug | The default install script fetches the latest version | Pinned the version-specific installer to 4.9.2, matching the tested VM |
| 2 | Manager killed or timed out on startup | No swap, and systemd's start timeout was too short for the manager's memory spike | Added a 2 GB swap file and a systemd `TimeoutStartSec=300` override |
| 3 | Reinstalls blocked by the broken previous install | Stale processes holding ports 1515 and 55000, corrupted package maintainer scripts | Killed the stale listeners, removed the broken `prerm`/`postrm` scripts, force-purged, then reinstalled cleanly |
| 4 | Indexer would not start | Corrupted OpenSearch security index and SSL errors from interrupted installs | Clean reinstall that regenerated certificates and the security index |
| 5 | Free RAM down to ~180 MB | Manager, indexer and other services competing on one host | Cut the indexer JVM heap from 2 GB to 800 MB |
| 6 | `wazuh-modulesd` at 188% CPU for days, then crash-looping | Hourly vulnerability-feed updates and inventory scans, plus a feed file corrupted by an interrupted download | Feed interval to 6 h, disabled unneeded hardware and OS inventory, cleared the corrupted feed and forced a clean re-download |
| 7 | Server freezing and SSH dropping | 80 to 89% CPU steal (`%st`): the VPS host was oversold | Diagnosed with `top`, raised it with the provider, reduced Wazuh's own load |
| 8 | Dashboard showed "No API available" while the API was healthy | Dashboard health check timing out during CPU-steal spikes | Proved the API was fine with a direct authenticated `curl` and documented the workaround |

A few of these in more detail:

**Startup timeouts (2).** The manager's memory use spikes during startup while it loads rules and decoders. With no swap, the kernel's OOM killer took it out. When it did survive, systemd gave up before it finished starting. The fix needed both a swap file to absorb the spike and a drop-in override:

```ini
# /etc/systemd/system/wazuh-manager.service.d/override.conf
[Service]
TimeoutStartSec=300
```

**The `modulesd` CPU problem (6).** `top` showed one Wazuh module pinning both cores for days. Its logs showed it re-downloading the vulnerability feed every hour and re-running full inventory scans. A partial download had also left a corrupted feed file, so it then started crash-looping. Moving the feed to every 6 hours, turning off inventory sections nobody used, and deleting the corrupted file so it could download cleanly brought it back to normal.

**CPU steal (7).** The freezes looked like a Wazuh problem but were not. `top` showed 80 to 89% in `%st`, meaning the hypervisor was giving this VM's CPU time to other tenants. No amount of tuning inside the VM fixes that, so I raised it with the provider and cut Wazuh's own load to keep the host usable in the meantime. A dedicated-CPU host is on the roadmap.

---

## 5. Results

```
Malicious requests reaching the app servers, per day

Before  ████████████████████████████████████████  ~2,000
After   ███▌                                       150 to 200
```

Malicious requests reaching the app servers dropped from about **2,000 a day to 150 to 200 a day**, a reduction of roughly **90%**. Once a scanner trips the probe rule it is cut off at the firewall, so its long tail of follow-up requests never reaches the application.

### Validated against real attacks

- **Active response tested live.** I triggered rule 100005 on purpose and confirmed the source was dropped at the host firewall.
- **WordPress config theft attempt** (`wp-config.php`) detected and investigated from Wazuh logs.
- **Cloud-hosted secret scanner** probing for `.aws/credentials` and other secrets identified and investigated.
- **Overseas SSH brute-force campaign** detected in the auth logs.

---

## 6. Limitations and next steps

Knowing what the system does not cover yet is part of running it well.

| Area | Gap | Why it matters | Next step |
|---|---|---|---|
| Scope | Blocks act at the host firewall | They stop sources that hit the origin directly. Traffic through the CDN arrives from CDN IPs, so a host block cannot stop it | Push blocks to the CDN's firewall through its API |
| Exposure | Origins reachable directly | Attackers can bypass the CDN and WAF entirely | Lock the origin firewalls to the CDN's published IP ranges |
| Untested | SSH brute-force rule 100001 | On one host the OS-level lockout cuts a source off after 4 failures, before the rule's threshold of 6, so the rule has never fired there | Lower the threshold or test it on a host without the lockout. I do not count it as proven coverage until then |
| Defence in depth | Dotfile paths | Detection is the only thing protecting files like `.env` | Web-server deny rules for dotfile paths, and a broader URL rule |
| Operations | Shared, oversold manager host | CPU steal causes dashboard timeouts | Move the manager to a dedicated-CPU host and add log rotation |

---

## 7. What I took from it

- **Restore the real client IP before anything else.** Every rule and every block depends on it. Without it, the SIEM would either see one CDN address or block the CDN itself.
- **Separate "attempt" from "success".** Auto-blocking the noisy, harmless part and paging a person only on the dangerous part keeps alerts meaningful.
- **A working test install proves little about production.** Most of the real work was memory, CPU and package-state problems that only appeared on a small shared VPS.
- **Not every slowdown is your software.** Checking `%st` saved a lot of pointless tuning.
- **Only claim coverage you have seen working.** Rule 100001 is configured, but I list it as untested on one host rather than counting it.

## Skills demonstrated

SIEM deployment (Wazuh, OpenSearch) · Custom detection rules · Active response and automated blocking · Log pipeline design · Nginx and Apache behind a CDN · Linux troubleshooting (systemd, dpkg, swap, JVM) · Performance tuning on constrained hosts · Threat hunting from logs · CIS benchmarking (SCA) · Risk documentation

---

*Config snippets are simplified to show structure. Production values, address ranges and full path lists are omitted.*
