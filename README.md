# IP Lookup

Bulk IP geolocation and intelligence tool. Fetches location, ISP, organization, and threat flags (proxy/VPN/hosting) for single or multiple IP addresses. Uses the free ip-api.com endpoint.

---

## Features

- Single IP or bulk lookup mode
- Geolocation (country, region, city, coordinates)
- ISP and organization identification
- Threat flags: mobile, proxy/VPN, hosting/datacenter
- Rate-limited to respect free API tier
- Results saved as JSON and plain text
- Multi-threaded bulk processing

---

## Requirements

- Python 3.8+
- requests
- colorama

---

## Installation

```bash
git clone https://github.com/yourusername/ip-lookup.git
cd ip-lookup
pip install -r requirements.txt
```

---

## Usage

```bash
python main.py
```

Interactive prompts:

```
[?] Mode - (1) Single IP, (2) Bulk from ips.txt:
```

### Single IP Mode

```
[?] Enter IP address: 8.8.8.8
```

Displays full info inline.

### Bulk Mode

Create `ips.txt` with one IP per line:

```
8.8.8.8
1.1.1.1
93.184.216.34
```

Then run and select mode 2:

```
[?] Threads (Default: 5, max 5 for free API):
```

---

## Output Format

```
12:04:31  SYS  IPs loaded | 50
12:04:31  SYS  Threads | 5 | Rate limit | 1.5s between requests

12:04:33  COP  8.8.8.8 | Mountain View, United States | Google LLC
12:04:34  COP  1.1.1.1 | Los Angeles, United States | Cloudflare Inc | [HOSTING]
12:04:36  DBG  10.0.0.1 | Failed | private range

12:04:40  INF  Complete | 8.42s
12:04:40  COP  Success | 48
12:04:40  DBG  Failed | 2
12:04:40  INF  JSON saved | output/lookup_20260519_120440.json
```

---

## API Fields Returned

| Field    | Description                          |
|----------|--------------------------------------|
| ip       | Queried IP address                   |
| country  | Country name                         |
| region   | State/region                         |
| city     | City name                            |
| zip      | Postal code                          |
| lat/lon  | Coordinates                          |
| timezone | IANA timezone                        |
| isp      | Internet service provider            |
| org      | Organization                         |
| as       | AS number and name                   |
| mobile   | True if mobile/cellular connection   |
| proxy    | True if proxy/VPN/Tor detected       |
| hosting  | True if datacenter/hosting IP        |

---

## Rate Limiting

The free ip-api.com tier allows 45 requests per minute. The tool enforces a 1.5s delay between requests by default. Max threads is capped at 5 to stay within limits.

For higher throughput, get a paid API key from ip-api.com and modify the API_URL in main.py.

---

## File Structure

```
ip-lookup/
  main.py            - Main script
  ips.txt            - Input IPs (one per line)
  requirements.txt   - Dependencies
  output/            - Results (auto-created)
  README.md          - This file
```

---

## License

MIT
