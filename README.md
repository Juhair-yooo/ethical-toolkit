# ☠ Kali Ethical Security Toolkit

**Authorised use only. Always obtain written permission before scanning any system you do not own.**

A private, self-hosted penetration testing dashboard backed by real `nmap` scans. No data leaves your machine — the backend runs locally, the frontend is a static HTML file.

---

## Features

| Module | What it does |
|---|---|
| **Host Discovery** | Ping sweep a range/CIDR — finds live hosts, MACs, latency |
| **Port Scan** | Quick (top 100), Full (all 65535), or UDP scan via nmap |
| **Service Probe** | Version detection + vuln script (`--script vuln`) |
| **DNS Enum** | A/AAAA/MX/NS/TXT/SOA records + subdomain brute-force |
| **WHOIS** | Registrar, dates, nameservers, country |
| **SSL/TLS Audit** | Certificate details, weak ciphers, vulnerability flags |
| **OS Detection** | OS fingerprinting with confidence scores |
| **Audit Log** | Every scan logged with user + timestamp |

---

## Quick Start (Kali Linux)

```bash
# 1. Download
git clone https://github.com/Juhair-yooo/ethical-toolkit.git kali-toolkit
cd kali-toolkit

# 2. Install system tools and Python packages
sudo apt-get install -y nmap whois dnsutils
pip3 install -r backend/requirements.txt --break-system-packages

# 3. (Optional) choose your own passwords
export TOOLKIT_ADMIN_PASSWORD='choose-a-strong-password'
export TOOLKIT_ANALYST_PASSWORD='choose-another-one'

# 4. Start the backend (sudo -E keeps the variables above; root is needed for OS detection)
sudo -E python3 backend/app.py

# 5. Open the frontend (in a second terminal)
xdg-open frontend/index.html
# or just open frontend/index.html in any browser
```

Or use the launcher, which does steps 2 and 4 for you:

```bash
sudo -E bash scripts/start.sh
```

If you skip step 3, the backend generates random passwords and **prints them once** in the terminal when it starts. Log in with `admin` or `analyst` and the password shown there.

If a scan tool is missing, the dashboard shows "Not installed: nmap. Run: sudo apt-get install -y nmap whois dnsutils" instead of empty results.

---

## Passwords

There are no default passwords. Passwords are read from environment variables, stored as salted hashes in memory, and never written to disk:

| User | Environment variable |
|---|---|
| `admin` | `TOOLKIT_ADMIN_PASSWORD` |
| `analyst` | `TOOLKIT_ANALYST_PASSWORD` |

### Adding users

In `backend/app.py`, add a line to the `USERS` dict:

```python
USERS = {
    "admin":   _password("TOOLKIT_ADMIN_PASSWORD", "admin"),
    "analyst": _password("TOOLKIT_ANALYST_PASSWORD", "analyst"),
    "newuser": _password("TOOLKIT_NEWUSER_PASSWORD", "newuser"),
}
```

---

## Architecture

```
kali-toolkit/
├── backend/
│   ├── app.py            # Flask API — all scan logic lives here
│   └── requirements.txt
├── frontend/
│   └── index.html        # Single-file UI (no build step needed)
├── scripts/
│   └── start.sh          # One-click launcher
└── README.md
```

- **Backend:** Flask on `127.0.0.1:5050` — only accessible from localhost
- **Frontend:** static HTML — open directly in a browser, no server needed
- **Auth:** token-based (8-hour sessions), all scan routes protected
- **Input checks:** targets must be a hostname, IP address or CIDR range, and can never start with `-`, so a target cannot be turned into an nmap option
- **Audit:** every scan is logged in memory with user + timestamp + target

---

## Production Hardening (optional)

- Put the backend behind nginx with HTTPS if exposing on a LAN
- Replace the in-memory `USERS` / `SESSIONS` with a proper DB (SQLite or Postgres)
- Add rate limiting: `pip3 install flask-limiter`
- Restrict CORS to your specific frontend origin in `app.py`

---

## Legal Notice

This tool is for authorised security testing only. Using it against systems without explicit written permission is illegal under the Computer Misuse Act, CFAA, Malaysia's Computer Crimes Act 1997, and equivalent laws worldwide. The authors accept no liability for misuse.
