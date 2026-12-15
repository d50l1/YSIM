**YSIM** is a Layer-2 (ARP spoofing) attack and assessment tool targeting **Zabbix Agent** deployments.
It lets you intercept and manipulate communication between Zabbix Agents (passive and active) and the
Zabbix Server, discover agents on a local network, and execute arbitrary Zabbix item keys on them —
including `system.run`, file reads (`vfs.file.contents`), directory listings (`vfs.dir.get`) and more.

> ⚠️ **Legal disclaimer**
> This tool is provided for **authorized security testing, red team engagements and lab research only**.
> Using it against systems you do not own or have explicit written permission to test is **illegal**.
> ARP spoofing disrupts the network for the affected hosts. You are solely responsible for your actions.

---

## Features

- 🔍 **Passive agent discovery** — ARP-sweep a subnet and probe every host on TCP/10050 for a valid
  Zabbix Agent response (`ZBXD` header).
- 📡 **Active agent discovery** — impersonate the Zabbix Server (TCP/10051), broadcast spoofed ARP,
  and collect hostnames of active agents as they connect.
- 🎯 **Targeted passive checks** — query a single passive agent with any item key.
- 🚀 **Mass active checks** — serve a malicious active-check configuration to every active agent on
  the network and collect their responses.
- 🧰 **Short command translation** — built-in helpers so you don't have to remember item key syntax:
  - `ls <path> [depth]` → `vfs.dir.get[...]`
  - `cat <file> [-e encoding]` → `vfs.file.contents[...]`
  - `run [-e encoding] <command>` → `system.run[...]` (Windows: auto `chcp 65001` wrapper)
  - `raw <key>` → pass a full item key as-is
- 💾 **Result export** — JSON, CSV or TXT output with nicely formatted tables.
- 🔒 **Clean ARP restoration** — spoofed ARP entries are restored both per-host and via broadcast
  after the scan finishes.
- 🧩 **No external daemons** — self-contained Python server, `iptables` REDIRECT rules and Scapy probes.
