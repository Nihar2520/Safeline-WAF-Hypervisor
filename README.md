# 🛡️ SafeLine WAF — Type-1 Hypervisor Security Platform

[![GitHub](https://img.shields.io/badge/GitHub-Nihar2520-181717?logo=github)](https://github.com/Nihar2520/Safeline-WAF-Hypervisor)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Ubuntu%2022.04-E95420?logo=ubuntu)](https://ubuntu.com)
[![WAF](https://img.shields.io/badge/WAF-ModSecurity%20v3-red)](https://github.com/SpiderLabs/ModSecurity)
[![CRS](https://img.shields.io/badge/OWASP%20CRS-v3.3.5-orange)](https://owasp.org/www-project-modsecurity-core-rule-set/)
[![Hypervisor](https://img.shields.io/badge/Hypervisor-KVM%2FQEMU-00ADEF?logo=linux)](https://www.linux-kvm.org)

> A production-ready Web Application Firewall running as a dedicated security domain inside a KVM/QEMU bare-metal hypervisor. Blocks SQL injection, XSS, command injection, path traversal, and DoS/DDoS attacks.

---

## 📋 Table of Contents

- [What This Does](#what-this-does)
- [Architecture](#architecture)
- [Project Structure](#project-structure)
- [Quick Start](#quick-start)
- [Scripts Reference](#scripts-reference)
- [Attack Coverage](#attack-coverage)
- [Rate Limiting Zones](#rate-limiting-zones)
- [Testing](#testing)
- [Monitoring & Logs](#monitoring--logs)
- [Operations Cheatsheet](#operations-cheatsheet)
- [Requirements](#requirements)

---

## What This Does

This project sets up a **Type-1 (bare-metal) hypervisor** with a dedicated WAF virtual machine that sits in front of your web application and inspects every request before it reaches your backend.

```
Internet → Physical NIC → WAF VM (NGINX + ModSecurity) → Backend App
                              ↑
                    Blocks SQLi, XSS, DoS, scanners
```

**Three protection layers:**

| Layer | Technology | Protects Against |
|-------|-----------|-----------------|
| Network | iptables + sysctl | SYN floods, UDP floods, IP spoofing, port scans |
| Application | NGINX rate limiting | HTTP floods, brute force, connection abuse |
| Payload | ModSecurity + OWASP CRS | SQL injection, XSS, RCE, LFI, path traversal |

---

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                  BARE METAL HOST (KVM)                  │
│                                                         │
│  ┌─────────────────┐      ┌──────────────────────────┐  │
│  │   WAF VM        │      │   App VM                 │  │
│  │  192.168.100.10 │─────▶│  192.168.100.20          │  │
│  │                 │      │                          │  │
│  │  NGINX          │      │  Your web application    │  │
│  │  ModSecurity    │      │  (Node, Python, PHP...)  │  │
│  │  Fail2ban       │      │                          │  │
│  │  iptables       │      └──────────────────────────┘  │
│  └────────┬────────┘                                    │
│           │ br0 (bridge)                                │
└───────────┼─────────────────────────────────────────────┘
            │
         Internet
```

**Security features of the WAF VM:**
- UEFI Secure Boot (OVMF firmware)
- IOMMU hardware isolation (VT-d/AMD-Vi)
- AppArmor MAC confinement on QEMU process
- Spectre/Meltdown CPU mitigations enabled
- Hardware watchdog (auto-reboots if WAF hangs)

---

## Project Structure

```
Safeline-WAF-Hypervisor/
├── configs/
│   ├── nginx/
│   │   └── waf-nginx.conf          # NGINX reverse proxy + rate limiting
│   └── modsecurity/
│       └── modsecurity.conf        # ModSecurity rules (SQLi, XSS, RCE...)
│
├── scripts/
│   ├── hypervisor/
│   │   └── setup-hypervisor.sh     # Step 1: KVM/QEMU bare-metal setup
│   ├── deploy/
│   │   └── deploy-waf.sh           # Step 2: Install WAF inside the VM
│   └── waf/
│       ├── iptables-dos-protection.sh  # DoS/DDoS iptables rules
│       └── test-waf.sh                 # Automated security tests
│
└── docs/
    └── SafeLine-WAF-Hypervisor.docx    # Full architecture document
```

---

## Quick Start

### Step 1 — Set up the hypervisor (on bare metal)

```bash
# On a fresh Ubuntu Server 22.04 machine
git clone https://github.com/Nihar2520/Safeline-WAF-Hypervisor.git
cd Safeline-WAF-Hypervisor

sudo bash scripts/hypervisor/setup-hypervisor.sh
```

> ⚠️ Requires a physical machine with Intel VT-x or AMD-V enabled in BIOS.

### Step 2 — Deploy the WAF (inside the WAF VM)

```bash
# After logging into the WAF VM
sudo bash scripts/deploy/deploy-waf.sh \
  --domain your-domain.com \
  --backend 192.168.100.20 \
  --backend-port 8080
```

### Step 3 — Apply DoS protection

```bash
sudo bash scripts/waf/iptables-dos-protection.sh
```

### Step 4 — Run the test suite

```bash
bash scripts/waf/test-waf.sh --target https://your-domain.com
```

---

## Scripts Reference

### `setup-hypervisor.sh`

Bootstraps the KVM/QEMU Type-1 hypervisor on bare metal.

```bash
sudo bash scripts/hypervisor/setup-hypervisor.sh [options]

Options:
  --bridge-iface   eth0       Physical NIC to bridge (default: eth0)
  --vm-ram         4096       WAF VM RAM in MB (default: 4096)
  --vm-vcpus       4          WAF VM vCPU count (default: 4)
```

**What it does:**
- Verifies CPU has VMX/SVM virtualization support
- Installs KVM, QEMU, libvirt
- Creates an isolated VM network (192.168.100.0/24)
- Creates a hardened QEMU VM definition with UEFI + AppArmor
- Enables IOMMU in GRUB for hardware VM isolation

---

### `deploy-waf.sh`

Installs and configures the full WAF stack inside the WAF VM.

```bash
sudo bash scripts/deploy/deploy-waf.sh [options]

Options:
  --domain         example.com       Your domain name
  --backend        192.168.100.20    Backend app IP
  --backend-port   8080              Backend app port
```

**What it installs:**
1. NGINX (official repo) + ModSecurity v3 module
2. OWASP Core Rule Set v3.3.5
3. SSL certificate (Let's Encrypt or self-signed for localhost)
4. Fail2ban with SQLi / XSS / HTTP flood jails
5. iptables DoS protection rules
6. Log rotation (30-day retention)

---

### `iptables-dos-protection.sh`

Applies iptables rules at the kernel network layer.

```bash
sudo bash scripts/waf/iptables-dos-protection.sh

Environment variables:
  WEB_PORT=443         HTTPS port (default: 443)
  HTTP_PORT=80         HTTP port (default: 80)
  SSH_PORT=22          SSH port (default: 22)
  TRUSTED_MGMT_IP=""   Restrict SSH to this IP only
```

---

### `test-waf.sh`

Runs an automated suite of attack tests against the deployed WAF.

```bash
bash scripts/waf/test-waf.sh --target https://your-domain.com
```

Exits `0` if all tests pass, `1` if any fail.

---

## Attack Coverage

### SQL Injection (ModSecurity Rules 1001–1007)

| Rule | Technique | Example |
|------|-----------|---------|
| 1001 | UNION SELECT | `?id=1 UNION SELECT 1,2,3--` |
| 1002 | Boolean blind | `?id=1 OR 1=1--` |
| 1003 | Time-based blind | `?id=1; SLEEP(5)--` |
| 1004 | Stacked queries | `?id=1; DROP TABLE users--` |
| 1005 | Schema enumeration | `information_schema.tables` |
| 1006 | Dangerous functions | `LOAD_FILE()`, `INTO OUTFILE` |
| 1007 | Tautologies | `admin'--` |

### Other Attacks

| Category | Covered |
|----------|---------|
| XSS | `<script>`, `onerror=`, `javascript:`, SVG injection |
| Path Traversal | `../`, URL-encoded, double-encoded |
| Command Injection | Pipe `\|`, semicolon `;`, backtick `` ` `` |
| Bad Scanners | sqlmap, nikto, nmap, masscan, dirbuster |
| DoS / DDoS | SYN flood, UDP flood, HTTP flood, Slowloris |
| Response Leaks | SQL errors, stack traces in responses |

---

## Rate Limiting Zones

Configured in `configs/nginx/waf-nginx.conf`:

| Zone | Endpoint | Rate | Burst |
|------|----------|------|-------|
| `general` | All pages | 100 req/s | 200 |
| `api` | `/api/*` | 50 req/s | 100 |
| `search` | `/search` | 10 req/s | 20 |
| `login` | `/login`, `/auth` | 5 req/s | 10 |

Exceeding the limit returns **HTTP 429 Too Many Requests**.

---

## Testing

```bash
# Run the full automated test suite
bash scripts/waf/test-waf.sh --target https://your-domain.com

# Manual spot tests
# Should return HTTP 403:
curl -k 'https://your-domain.com/?id=1+UNION+SELECT+1,2,3--'
curl -k 'https://your-domain.com/?q=<script>alert(1)</script>'
curl -k 'https://your-domain.com/?file=../../etc/passwd'

# Should return HTTP 200:
curl -k 'https://your-domain.com/'
curl -k 'https://your-domain.com/health'
```

**Test groups:**

| Group | Tests | Checks |
|-------|-------|--------|
| SQL Injection | 8 | All major SQLi techniques |
| XSS | 4 | Script/event/protocol injection |
| Path Traversal | 3 | Raw, URL-encoded, double-encoded |
| Command Injection | 3 | Pipe, semicolon, backtick |
| Scanner Agents | 5 | sqlmap, nikto, nmap, masscan |
| Rate Limiting | 1 | 60 rapid requests → HTTP 429 |
| Security Headers | 5 | HSTS, X-Frame, CSP, etc. |
| Legitimate Traffic | 4 | No false positives |

---

## Monitoring & Logs

| Log File | What's In It |
|----------|-------------|
| `/var/log/nginx/waf-access.log` | Every request — IP, status, timing |
| `/var/log/modsec/audit.log` | Blocked attacks with full detail |
| `/var/log/fail2ban.log` | Auto-banned IPs |
| `/var/log/kern.log` | iptables DROP events |

```bash
# Watch live traffic
tail -f /var/log/nginx/waf-access.log

# See blocked attacks in real time
tail -f /var/log/modsec/audit.log

# Count SQLi blocks today
grep 'SQL Injection' /var/log/modsec/audit.log | grep $(date +%Y%m%d) | wc -l

# Top attacking IPs
awk '{print $1}' /var/log/nginx/waf-access.log | sort | uniq -c | sort -rn | head -10

# Currently banned IPs
fail2ban-client status nginx-sqli
```

---

## Operations Cheatsheet

```bash
# VM management
virsh start waf-vm
virsh shutdown waf-vm
virsh console waf-vm
virsh list --all

# NGINX
nginx -t                    # Test config before reloading
nginx -s reload             # Reload without downtime

# Fail2ban
fail2ban-client status nginx-sqli          # See banned IPs
fail2ban-client set nginx-sqli banip 1.2.3.4    # Manual ban
fail2ban-client set nginx-sqli unbanip 1.2.3.4  # Unban

# iptables
iptables -L INPUT -n --line-numbers        # Show current rules
iptables -D INPUT 5                        # Delete rule #5
iptables-save > /etc/iptables/rules.v4    # Save rules
```

---

## Requirements

### Hypervisor Host (bare metal)
- Ubuntu Server 22.04 LTS
- CPU with **Intel VT-x** or **AMD-V** (check: `grep -E 'vmx|svm' /proc/cpuinfo`)
- **VT-d / AMD-Vi** enabled in BIOS for IOMMU support
- Minimum 16 GB RAM, 100 GB SSD
- 2 NICs recommended (one for traffic, one for management)

### WAF VM (inside the hypervisor)
- 4 GB RAM, 4 vCPUs, 40 GB disk
- Ubuntu Server 22.04
- Root access during deployment

### Network
- The WAF VM must be reachable on port 80/443 from the internet
- Backend VM must be reachable from the WAF VM on the app port

---

## License

MIT License — see [LICENSE](LICENSE) for details.

---

> **Tip:** Run `bash scripts/waf/test-waf.sh` after every config change to make sure you haven't accidentally broken the WAF or introduced false positives.

---

## Contributing

Pull requests are welcome! If you find a bug or want to add a new WAF rule or feature:

1. Fork the repo
2. Create a branch: `git checkout -b feature/your-feature-name`
3. Commit your changes: `git commit -m "Add: your feature"`
4. Push and open a Pull Request

Please run `bash scripts/waf/test-waf.sh` before submitting to make sure nothing is broken.

---

## Author

**Nihar** — [@Nihar2520](https://github.com/Nihar2520)

> ⭐ If this project helped you, consider starring the repo!
