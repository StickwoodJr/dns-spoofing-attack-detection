# DNS Spoofing Attack & Detection Lab

A segmented VMware Workstation lab simulating a DNS spoofing attack from an external WAN segment against an internal LAN host, paired with real-time IDS/SIEM detection using Suricata, Wazuh, and Sysmon, plus packet-level verification in Wireshark.

Built as my portion of a Seneca Polytechnic incident response project (SEC320).

> **Note:** All testing was performed inside an isolated virtual lab with no external targets.

---

## Lab Topology

The lab is split into two VMware subnets to mirror a basic business network, with an Ubuntu Server VM sitting between them as both the router (IP forwarding + `dnsmasq` with caching disabled) and the Suricata IDS sensor.

```mermaid
flowchart LR
    subgraph WAN["WAN Subnet - VMnet2 NAT (10.10.4.0/24)"]
        GW["WAN Gateway<br/>10.10.4.2/24"]
        KALI["Attacker (kali-attacker)<br/>eth0: 10.10.4.10/24"]
        SW1{{"VMnet2 Switch"}}
        GW --- SW1
        KALI --- SW1
    end

    RTR["Router / IDS (routervm)<br/>Ubuntu Server 24.04"]

    subgraph LAN["LAN Subnet - VMnet3 Host-Only (172.16.4.0/24)"]
        SW2{{"VMnet3 Switch"}}
        WIN["Victim (win10-victim)<br/>Ethernet0: 172.16.4.10/24"]
        SIEM["SIEM (wazuh-siem)<br/>eth0: 172.16.4.20/24"]
        SW2 --- WIN
        SW2 --- SIEM
    end

    SW1 ---|"ens33: 10.10.4.1/24"| RTR
    RTR ---|"ens37: 172.16.4.1/24"| SW2

    classDef wanNode fill:#2b151a,stroke:#f43f5e,color:#ffe4e6
    classDef gwNode fill:#1f2937,stroke:#94a3b8,color:#f1f5f9
    classDef swNode fill:#1e293b,stroke:#64748b,color:#cbd5e1
    classDef rtrNode fill:#0f2e24,stroke:#10b981,color:#d1fae5,stroke-width:2px
    classDef lanNode fill:#0f273d,stroke:#38bdf8,color:#e0f2fe
    classDef siemNode fill:#261738,stroke:#a855f7,color:#f3e8ff

    class KALI wanNode
    class GW gwNode
    class SW1,SW2 swNode
    class RTR rtrNode
    class WIN lanNode
    class SIEM siemNode

    style WAN fill:#191015,stroke:#f43f5e,stroke-dasharray: 5 5,color:#fda4af
    style LAN fill:#0e1b29,stroke:#38bdf8,stroke-dasharray: 5 5,color:#7dd3fc
```

| Role | Hostname | OS | Network & IP | Default Gateway |
| :--- | :--- | :--- | :--- | :--- |
| Attacker | `kali-attacker` | Kali Linux | WAN (`VMnet2` NAT): `10.10.4.10/24` | `10.10.4.2` (LAN via `10.10.4.1`) |
| Router / IDS | `routervm` | Ubuntu Server 24.04 | WAN: `10.10.4.1/24` / LAN: `172.16.4.1/24` | `10.10.4.2` |
| Victim | `win10-victim` | Windows 10 | LAN (`VMnet3` Host-Only): `172.16.4.10/24` | `172.16.4.1` |
| SIEM | `wazuh-siem` | Wazuh | LAN (`VMnet3` Host-Only): `172.16.4.20/24` | `172.16.4.1` |

Before running the attack, baseline pings confirmed routing between WAN and LAN, `example.com` resolved to its real public IPs (`104.20.23.154` and `172.66.147.243`), Suricata was active on both router interfaces in `AF_PACKET` mode, and both the router and Windows 10 Wazuh agents were reporting.

---

## Attack Walkthrough

1. **Reconnaissance:** Captured passive traffic on the WAN segment with `tcpdump`, then ran an Nmap UDP scan on port 53 against the router to confirm `dnsmasq 2.91` was forwarding DNS for the LAN.
2. **Mock Landing Page:** Hosted a basic HTML landing page on Kali using Python's `http.server` on port 80 to confirm redirection and log incoming victim HTTP requests.
3. **MiTM Positioning & Winning the DNS Race:** Enabled IP forwarding on Kali and ran two-way `arpspoof` between the router and WAN gateway. Two issues came up during testing:
   - Direct gateway replies were refreshing the router's ARP table and bypassing Kali. Adding an `iptables` NAT masquerade rule on Kali kept traffic flowing through the attacker host.
   - Metasploit's default 500 ms capture timeout lost the race to upstream DNS. Lowering `TIMEOUT` to 1 ms and adding a 150 ms `tc netem` delay on forwarded upstream packets let the forged answer arrive first.
4. **DNS Injection:** Ran Metasploit's `auxiliary/spoof/dns/native_spoofer` filtered to UDP port 53 traffic from `10.10.4.1`, returning `10.10.4.10` as the A record for `example.com`.

![ARP spoofing and Metasploit native_spoofer running on Kali](assets/kali-arp-dns-spoof.png)

5. **Victim Verification:** After flushing the Windows DNS cache, `nslookup` and `ping` resolved `example.com` straight to `10.10.4.10`. Checking `ipconfig /displaydns` afterward showed an empty cache because Metasploit sends spoofed records with a TTL of 0. Opening `http://example.com` in Microsoft Edge loaded the fake landing page and logged a `200 OK` GET request on Kali.

![Windows 10 resolving example.com to the attacker IP](assets/win10-spoofed-dns.png)

![Microsoft Edge redirected to the mock landing page](assets/edge-redirect.png)

---

## Detection & Forensics

### 1. Suricata Custom Rules

Suricata monitored both router interfaces with two custom rules in [`rules/suricata-local.rules`](rules/suricata-local.rules):

- **SID 1000001:** Alerts when an external UDP/53 DNS response returns an IP in the private `10.10.4.x` subnet.
- **SID 1000002:** Threshold rule alerting on bursts of conflicting upstream DNS replies arriving at the router within a 1-second window.

![Suricata fast.log alerts](assets/suricata-fast-log.png)

### 2. Wazuh SIEM & Sysmon Correlation

The router's Wazuh agent forwarded Suricata's `eve.json` alerts (matched by built-in Wazuh Rule `86601`), while the Windows 10 agent collected Microsoft Sysmon Event ID 3 network connections. Since Wazuh's default Sysmon Event ID 3 rule (`61605`) logs at level 0 and doesn't surface on the dashboard, I added a level-10 child rule (`100002`) in [`rules/wazuh-local_rules.xml`](rules/wazuh-local_rules.xml).

Filtering Threat Hunting for Suricata SID `1000001` alongside Sysmon Event ID 3 produced a direct timeline: the router logged the forged DNS reply at `15:33:23`, and 2 seconds later (`15:33:25`) the Windows 10 host opened outbound TCP port 80 connections to `10.10.4.10`.

![Wazuh SIEM dashboard correlating Suricata and Sysmon alerts](assets/wazuh-correlated-alerts.png)

### 3. Wireshark Race-Condition Verification

Inspecting the router's WAN packet capture filtered on `dns.qry.name == "example.com"` confirmed duplicate, conflicting answers for the same DNS Transaction IDs (`0xf4c5`, `0x7033`, `0x36af`). On `0xf4c5`, the forged `10.10.4.10` response arrived in Frame 4 and the real public IPs arrived 23 ms later in Frame 11.

![Wireshark packet capture showing conflicting DNS replies](assets/wireshark-race-condition.png)

### Detection Workflow

![Detection methodology flowchart](assets/detection-flowchart.jpg)

---

## Indicators of Compromise

| Category | Indicator | Source |
| :--- | :--- | :--- |
| Spoofed DNS Answer | `10.10.4.10` returned as A record for `example.com` instead of `104.20.23.154` / `172.66.147.243` | Suricata, Wazuh, Wireshark, `nslookup` |
| Duplicate DNS Replies | Conflicting responses for Transaction IDs `0xf4c5`, `0x7033`, `0x36af` | Router WAN PCAP in Wireshark |
| Outbound Victim Connection | TCP port 80 connection from `172.16.4.10` to `10.10.4.10` at `15:33:25` | Sysmon Event ID 3 (Wazuh Rule `100002`) |
| IDS / SIEM Alerts | Suricata SIDs `1000001` & `1000002`; Wazuh Rules `86601` & `100002` | `fast.log`, `eve.json`, Wazuh Dashboard |
| Attacker HTTP Log | `172.16.4.10 - "GET / HTTP/1.1" 200` | Kali Python HTTP server |

---

## Countermeasures

1. **Deploy DNSSEC** so resolvers cryptographically verify DNS responses and discard forged answers.
2. **Encrypt upstream DNS (DoT / DoH)** between the router and upstream resolvers so on-path attackers can't inspect or inject replies.
3. **Enable Dynamic ARP Inspection (DAI) / static ARP entries** to block Layer 2 ARP poisoning between the router and gateway.
4. **Enforce DNS egress filtering** restricting outbound DNS to approved resolvers and dropping external DNS responses that return private RFC 1918 addresses.
5. **Enforce HTTPS-first in browsers** so redirected HTTP traffic triggers certificate errors instead of loading silently.
