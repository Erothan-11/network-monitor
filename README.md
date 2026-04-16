# Network Monitor

![Python](https://img.shields.io/badge/Python_3-3776AB?style=flat-square&logo=python&logoColor=white)
![Linux](https://img.shields.io/badge/Linux-FCC624?style=flat-square&logo=linux&logoColor=black)
![License](https://img.shields.io/badge/License-GPL_3.0-blue?style=flat-square)

Real-time network connection monitor with terminal dashboard, suspicious port detection, ARP spoofing alerts and connection logging. Pure Python 3, no external dependencies.

## Features

| Feature | Description |
|---|---|
| **Live dashboard** | Auto-refreshing terminal UI with connections, listeners, stats |
| **Suspicious ports** | Alerts on connections to known bad ports (4444, 5555, 31337, 6667...) |
| **ARP spoofing detection** | Detects MAC address changes and duplicate MACs |
| **Top remote IPs** | Visual bar chart of most connected IPs |
| **Listening ports** | Shows all services listening with process names |
| **Alert logging** | Log all alerts to file for later analysis |
| **JSON export** | Export all connections on exit for forensics |

## Usage

```bash
# Start monitoring (default: 3s refresh)
sudo python3 netmon.py

# Custom refresh interval
sudo python3 netmon.py -i 5

# Log alerts to file
sudo python3 netmon.py --log alerts.log

# Export connections on exit
sudo python3 netmon.py --json connections.json

# All options
sudo python3 netmon.py -i 2 --log alerts.log --json export.json
```

Press `Ctrl+C` to stop and see summary.

## Suspicious Port Detection

Automatically alerts on connections to:
`4444` (Metasploit) `5555` (Backdoor) `1234` (Backdoor) `31337` (Back Orifice) `6666/6667` (IRC) `9001` (Tor) `12345` (NetBus) `27374` (SubSeven) `65535`

## Requirements

- Python 3.6+
- Linux (uses `ss` and `ip` commands)
- Root recommended for full process visibility
- No external dependencies

## License

GPL-3.0
