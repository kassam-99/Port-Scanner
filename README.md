# Port-Scanner

PortScanner is a Python-based network reconnaissance utility for **authorized
security testing, administration, and education**. It scans target hosts for
open TCP/UDP ports, grabs service banners, performs basic OS and service-version
detection, retrieves SSL certificate details, and generates reports in CSV, TXT,
and JSON formats.

## Scan Flow

```mermaid
flowchart TD
    A[Target input<br/>IP / domain / CIDR / file:hosts.txt] --> B[Target resolution<br/>DNS lookup / ARP discovery]
    B --> C[Port parsing<br/>lists, ranges, named services, keywords]
    C --> D{Scan engine}
    D -->|connect| E[TCP connect scan<br/>no root required]
    D -->|SYN| F[SYN scan<br/>scapy raw packets]
    D -->|ACK / Window / FIN / Xmas / NULL| G[Other scapy raw scans<br/>root required]
    E --> H[Banner grab & detection<br/>service/version, OS, SSL cert, geolocation]
    F --> H
    G --> H
    H --> I{Save report?}
    I -->|yes| J[Report generator<br/>CSV / TXT / JSON]
    I -->|no| K[Console output]
```

---

## Authorized Use Only / Disclaimer

This tool is intended **exclusively** for use against systems and networks that
you own or for which you have **explicit, written authorization** to test.
Port scanning and network reconnaissance of systems without permission may be
**illegal** in many jurisdictions and may violate acceptable-use policies.

- Use this software for **educational purposes, lab environments, and authorized
  penetration testing / network administration** only.
- You are solely responsible for complying with all applicable local, national,
  and international laws.
- The author and contributors accept **no liability** for misuse or for any
  damage caused by this program.

By using this tool you agree that you have the necessary authorization for any
target you scan.

---

## Features

1. **Port Scanning** — TCP connect scans plus raw-packet SYN, ACK, Window, FIN,
   Xmas, and NULL scans (raw-packet scans require root/administrator
   privileges).
2. **Banner Grabbing** — Retrieve banners from open TCP ports and selected UDP
   services (SNMP, NTP, DNS).
3. **Service & Version Detection** — Best-effort service identification from
   banners and the system services database.
4. **OS Detection** — Basic TTL/window-based fingerprinting.
5. **SSL Certificate Retrieval** — Inspect certificate issuer details on TLS
   services.
6. **Geolocation** — Optional IP geolocation lookup (uses the public
   `ip-api.com` service).
7. **Host Discovery** — ARP-based discovery for local subnets (CIDR input).
8. **Reporting** — Export results as CSV, TXT, and JSON.
9. **Nmap-style timing templates** — `T0` (paranoid) through `T5` (insane).

---

## Requirements

- Python 3.8+
- Third-party packages (see `requirements.txt`): `requests`, `scapy`,
  `cryptography` (used to parse SSL certificate issuers).
  Everything else used (`socket`, `ssl`, `ipaddress`, `threading`, `queue`,
  `csv`, `json`, ...) is part of the Python standard library and does **not**
  need to be installed.
- **Raw-packet scans** (SYN/ACK/Window/FIN/Xmas/NULL), ARP host discovery, MAC
  lookup, and OS detection use `scapy` and require **root/administrator
  privileges**. The `connect` scan works without elevated privileges.

---

## Hardware

One Linux machine with a wired or Wi-Fi network card is enough. ARP discovery and MAC lookup only work inside the same subnet. TCP scans also pass the router.

![Port-Scanner lab setup](docs/lab_setup.png)

### Parts

<table>
  <tr>
    <td align="center" valign="top" width="50%"><img src="docs/components/switch.jpg" width="250" alt="8-port Ethernet switch (Netgear GS108)"><br><b>Ethernet switch</b><br>Connects the hosts of the subnet</td>
    <td align="center" valign="top" width="50%"><img src="docs/components/router.jpg" width="250" alt="Wi-Fi router (TP-Link AX1500)"><br><b>Wi-Fi router</b><br>Gateway to other networks</td>
  </tr>
</table>

The photos show the type of part, not this exact build. Credits: [docs/CREDITS.md](docs/CREDITS.md).

### Schematic

![Ethernet connection of the scanning host](docs/schematic_network.svg)

---

## Getting Started

Clone the repository:

    git clone https://github.com/kassam-99/Port-Scanner.git
    cd Port-Scanner

Install dependencies:

    pip install -r requirements.txt

Run the scanner:

    python3 PortScanner.py

Raw-packet scan types require elevated privileges, e.g.:

    sudo python3 PortScanner.py

---

## Running with Docker

A `Dockerfile` is provided to give a **reproducible dependency environment**
(`python:3.12-slim` plus `libpcap`, `iproute2`, `ping`, `net-tools`, and the
pinned Python packages). This is important because scapy's raw-packet scans are
sensitive to the underlying libpcap / networking tooling.

> **Note:** Docker here is used for **reproducible dependencies, not for
> isolation.** Raw-socket scanning requires host networking and elevated
> capabilities (below), so the container is *not* sandboxed from your network.
> The **Authorized Use Only** disclaimer above applies in full: only scan hosts
> you own or are explicitly authorized to test.

### Build

    docker build -t port-scanner .

### Run (interactive)

Raw-packet scans (`syn`/`ack`/`window`/`fin`/`xmas`/`null`), ARP host discovery,
MAC lookup and OS detection need host networking plus the `NET_RAW` /
`NET_ADMIN` capabilities:

    docker run --rm -it --net=host --cap-add=NET_RAW --cap-add=NET_ADMIN port-scanner

The `-it` flags are required because the tool presents an interactive menu.

To persist the generated CSV/TXT/JSON reports on your host, mount a volume onto
the working directory:

    docker run --rm -it --net=host --cap-add=NET_RAW --cap-add=NET_ADMIN \
        -v "$(pwd)/reports:/app/reports" port-scanner

(When prompted for a report filename, prefix it with `reports/`, e.g.
`reports/ReportJSON`, so the file lands in the mounted volume.)

The `connect` scan type works without raw capabilities, but `--net=host` is still
recommended so the container can reach your intended targets directly.

### Using docker compose

A `docker-compose.yml` is included with the host networking, capabilities, TTY,
and reports volume already configured. Because the tool is interactive, use
`run` so the menu is attached to your terminal:

    docker compose run --rm portscanner

---

## Usage

The tool runs an interactive menu:

1. **Scan Ports** — prompts for the parameters below.
2. **Show Usage Examples** — prints worked examples for every option.
3. **Exit**

### Scan parameters

| Parameter   | Description | Example values |
|-------------|-------------|----------------|
| Targets     | IP, domain, CIDR subnet, comma-separated list, or `file:hosts.txt` | `127.0.0.1`, `example.com`, `192.168.1.0/24` |
| Ports       | Comma list, ranges, named services, or keywords | `80,443`, `1-1024`, `http,ssh`, `all`, `all_tcp_only`, `all_udp_only`, `all_common_ports`, `full_range`, `well_known`, `registered`, `dynamic` / `private` |
| Transport   | Transport layer | `tcp`, `udp`, `all` |
| Scan type   | Scan technique | `connect`, `syn`, `ack`, `window`, `fin`, `xmas`, `null`, `all` |
| Timeout     | Per-probe timeout in seconds | `2` |
| Retries     | Connect-scan retry count | `3` |
| Timing      | Nmap-style timing template | `T0`–`T5` |
| Verbose     | Print detailed output | `True` / `False` |
| Save report | Write CSV/TXT/JSON reports | `True` / `False` |

### Example (authorized localhost scan)

    $ python3 PortScanner.py
    [>] Enter your choice: 1
    [>] Targets: 127.0.0.1
    [>] Ports: 22,80,443
    [>] Transport (tcp/udp/all): tcp
    [>] Scan type: connect
    [>] Timeout (seconds): 2
    [>] Retries: 3
    [>] Timing (T0-T5): T3
    [>] Verbose (True/False): True
    [>] Save report to file (True/False): False

Targets can also be loaded from a file (one host per line):

    [>] Targets: file:hosts.txt

---

## Reports

When "Save report to file" is enabled, the scanner writes three reports (CSV,
TXT, and JSON). For each one it prompts interactively for a filename; press
Enter to accept the default:

- `ReportCSV.csv`
- `ReportText.txt`
- `ReportJSON.json`

(Existing files are never overwritten; a numeric suffix such as `ReportCSV(1).csv`
is appended.)

---

## Screenshots

<!-- Add a screenshot of an authorized scan here once available:
![PortScanner interactive scan](docs/screenshots/scan-demo.png)
-->

---

## Contributing

Contributions, bug reports, and feature requests are welcome. Please keep this
project a **legitimate network utility** — contributions that add exploitation,
evasion, or mass-targeting capabilities will not be accepted. Fork the
repository, make your changes, and submit a pull request.

## License

This project is open source. See the repository for license details.
