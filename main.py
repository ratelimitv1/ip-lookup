"""
IP Lookup - Bulk IP geolocation and information tool.
Fetches ISP, location, timezone, and threat data for IP addresses.
"""

import os
import sys
import time
import json
import threading
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

try:
    import requests
except ImportError:
    print("Install requests: pip install requests")
    sys.exit(1)

from colorama import Fore, Style, init
init()

# ─────────────────────────────────────────────────────────────────────────────
#  CONFIG
# ─────────────────────────────────────────────────────────────────────────────
DEFAULT_THREADS = 5
API_URL = "http://ip-api.com/json/{ip}?fields=status,message,country,regionName,city,zip,lat,lon,timezone,isp,org,as,mobile,proxy,hosting,query"
RATE_LIMIT_DELAY = 1.5  # ip-api free tier: 45 req/min

INPUT_FILE = "ips.txt"
OUTPUT_DIR = "output"

# ─────────────────────────────────────────────────────────────────────────────
#  STATE
# ─────────────────────────────────────────────────────────────────────────────
stats = {"success": 0, "failed": 0, "total": 0}
stats_lock = threading.Lock()
print_lock = threading.Lock()
results = []
results_lock = threading.Lock()

# ─────────────────────────────────────────────────────────────────────────────
#  HELPERS
# ─────────────────────────────────────────────────────────────────────────────
def get_timestamp() -> str:
    return datetime.now().strftime("%H:%M:%S")

def log(log_type: str, message: str):
    timestamp = get_timestamp()
    with print_lock:
        if log_type == "COP":
            tag = f"{Fore.GREEN}COP{Style.RESET_ALL}"
        elif log_type == "DBG":
            tag = f"{Fore.RED}DBG{Style.RESET_ALL}"
        elif log_type == "WAR":
            tag = f"{Fore.YELLOW}WAR{Style.RESET_ALL}"
        elif log_type == "INF":
            tag = f"{Fore.BLUE}INF{Style.RESET_ALL}"
        elif log_type == "SYS":
            tag = f"{Fore.MAGENTA}SYS{Style.RESET_ALL}"
        else:
            tag = f"{Fore.WHITE}{log_type}{Style.RESET_ALL}"
        print(f"{Fore.WHITE}{timestamp}{Style.RESET_ALL}  {tag}  {Fore.WHITE}{message}{Style.RESET_ALL}")

def load_ips(path: str) -> list:
    if not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8") as f:
        lines = [l.strip() for l in f if l.strip() and not l.strip().startswith("#")]
    seen = set()
    unique = []
    for ip in lines:
        if ip not in seen:
            seen.add(ip)
            unique.append(ip)
    return unique

# ─────────────────────────────────────────────────────────────────────────────
#  LOOKUP
# ─────────────────────────────────────────────────────────────────────────────
def lookup_ip(ip: str) -> dict:
    try:
        url = API_URL.replace("{ip}", ip)
        resp = requests.get(url, timeout=10)
        data = resp.json()

        if data.get("status") == "success":
            with stats_lock:
                stats["success"] += 1

            info = {
                "ip": data.get("query", ip),
                "country": data.get("country", "N/A"),
                "region": data.get("regionName", "N/A"),
                "city": data.get("city", "N/A"),
                "zip": data.get("zip", "N/A"),
                "lat": data.get("lat", 0),
                "lon": data.get("lon", 0),
                "timezone": data.get("timezone", "N/A"),
                "isp": data.get("isp", "N/A"),
                "org": data.get("org", "N/A"),
                "as": data.get("as", "N/A"),
                "mobile": data.get("mobile", False),
                "proxy": data.get("proxy", False),
                "hosting": data.get("hosting", False),
            }

            with results_lock:
                results.append(info)

            flags = []
            if info["mobile"]:
                flags.append("MOBILE")
            if info["proxy"]:
                flags.append("PROXY")
            if info["hosting"]:
                flags.append("HOSTING")
            flag_str = f" | [{', '.join(flags)}]" if flags else ""

            log("COP", f"{ip} | {info['city']}, {info['country']} | {info['isp'][:30]}{flag_str}")
            return info
        else:
            with stats_lock:
                stats["failed"] += 1
            msg = data.get("message", "Unknown error")
            log("DBG", f"{ip} | Failed | {msg}")
            return {}

    except requests.Timeout:
        with stats_lock:
            stats["failed"] += 1
        log("DBG", f"{ip} | Timeout")
        return {}
    except Exception as e:
        with stats_lock:
            stats["failed"] += 1
        log("DBG", f"{ip} | Error | {str(e)[:40]}")
        return {}

def lookup_single(ip: str):
    """Lookup with rate limiting for free API."""
    result = lookup_ip(ip)
    time.sleep(RATE_LIMIT_DELAY)
    return result

# ─────────────────────────────────────────────────────────────────────────────
#  OUTPUT
# ─────────────────────────────────────────────────────────────────────────────
def save_results():
    if not results:
        return

    os.makedirs(OUTPUT_DIR, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    # JSON output
    json_path = f"{OUTPUT_DIR}/lookup_{timestamp}.json"
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)

    # Text output
    txt_path = f"{OUTPUT_DIR}/lookup_{timestamp}.txt"
    with open(txt_path, "w", encoding="utf-8") as f:
        for r in results:
            f.write(f"IP: {r['ip']}\n")
            f.write(f"Location: {r['city']}, {r['region']}, {r['country']}\n")
            f.write(f"Coords: {r['lat']}, {r['lon']}\n")
            f.write(f"Timezone: {r['timezone']}\n")
            f.write(f"ISP: {r['isp']}\n")
            f.write(f"Org: {r['org']}\n")
            f.write(f"AS: {r['as']}\n")
            f.write(f"Mobile: {r['mobile']} | Proxy: {r['proxy']} | Hosting: {r['hosting']}\n")
            f.write("-" * 50 + "\n")

    log("INF", f"JSON saved | {json_path}")
    log("INF", f"Text saved | {txt_path}")

# ─────────────────────────────────────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────────────────────────────────────
def main():
    if os.name == "nt":
        os.system("")

    os.system('cls' if os.name == 'nt' else 'clear')
    print("")

    # Mode selection
    mode = input(f"{Fore.LIGHTBLACK_EX}[{Fore.WHITE}?{Fore.LIGHTBLACK_EX}]{Style.RESET_ALL} Mode - (1) Single IP, (2) Bulk from {INPUT_FILE}: ").strip()

    if mode == "1":
        ip = input(f"{Fore.LIGHTBLACK_EX}[{Fore.WHITE}?{Fore.LIGHTBLACK_EX}]{Style.RESET_ALL} Enter IP address: ").strip()
        if not ip:
            log("DBG", "No IP provided")
            return

        print("")
        log("SYS", f"Looking up | {ip}")
        print("")

        info = lookup_ip(ip)
        if info:
            print("")
            log("INF", f"IP        | {info['ip']}")
            log("INF", f"Location  | {info['city']}, {info['region']}, {info['country']}")
            log("INF", f"Coords    | {info['lat']}, {info['lon']}")
            log("INF", f"Timezone  | {info['timezone']}")
            log("INF", f"ISP       | {info['isp']}")
            log("INF", f"Org       | {info['org']}")
            log("INF", f"AS        | {info['as']}")
            log("INF", f"Mobile    | {info['mobile']}")
            log("INF", f"Proxy     | {info['proxy']}")
            log("INF", f"Hosting   | {info['hosting']}")

    elif mode == "2":
        ips = load_ips(INPUT_FILE)
        if not ips:
            log("DBG", f"No IPs found in {INPUT_FILE}")
            log("INF", f"Create {INPUT_FILE} with one IP per line")
            return

        try:
            thread_input = input(f"{Fore.LIGHTBLACK_EX}[{Fore.WHITE}?{Fore.LIGHTBLACK_EX}]{Style.RESET_ALL} Threads (Default: {DEFAULT_THREADS}, max 5 for free API): ").strip()
            threads = min(int(thread_input), 5) if thread_input else DEFAULT_THREADS
        except ValueError:
            threads = DEFAULT_THREADS

        stats["total"] = len(ips)
        print("")
        log("SYS", f"IPs loaded | {len(ips)}")
        log("SYS", f"Threads | {threads} | Rate limit | {RATE_LIMIT_DELAY}s between requests")
        print("")

        start_time = time.time()

        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = [executor.submit(lookup_single, ip) for ip in ips]
            for future in as_completed(futures):
                try:
                    future.result()
                except Exception:
                    pass

        elapsed = time.time() - start_time

        print("")
        log("INF", f"Complete | {elapsed:.2f}s")
        log("COP", f"Success | {stats['success']}")
        log("DBG", f"Failed | {stats['failed']}")

        save_results()

    else:
        log("DBG", "Invalid mode selected")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("")
        log("WAR", "Interrupted")
        save_results()
