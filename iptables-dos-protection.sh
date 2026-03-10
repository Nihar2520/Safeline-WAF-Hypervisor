#!/usr/bin/env bash
# ============================================================
# SafeLine WAF - iptables DoS / DDoS Protection
# Type-1 Hypervisor Network Layer Hardening
# Run as: sudo bash iptables-dos-protection.sh
# ============================================================
set -euo pipefail

WEB_PORT="${WEB_PORT:-443}"
HTTP_PORT="${HTTP_PORT:-80}"
SSH_PORT="${SSH_PORT:-22}"
TRUSTED_MGMT_IP="${TRUSTED_MGMT_IP:-}"   # Set to your management IP

log() { echo "[$(date '+%Y-%m-%d %H:%M:%S')] $*"; }
rule() { iptables "$@" 2>/dev/null || true; }
rule6() { ip6tables "$@" 2>/dev/null || true; }

log "=== Applying SafeLine WAF iptables DoS Protections ==="

# ── Flush & Reset ──────────────────────────────────────────
rule -F; rule -X; rule -Z
rule -t nat -F; rule -t nat -X
rule -t mangle -F; rule -t mangle -X
rule6 -F; rule6 -X; rule6 -Z

# ── Default Policies: DROP everything ─────────────────────
rule -P INPUT DROP
rule -P FORWARD DROP
rule -P OUTPUT ACCEPT

rule6 -P INPUT DROP
rule6 -P FORWARD DROP
rule6 -P OUTPUT ACCEPT

# ── Loopback ───────────────────────────────────────────────
rule -A INPUT -i lo -j ACCEPT
rule -A OUTPUT -o lo -j ACCEPT

# ── Allow established/related connections ─────────────────
rule -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# ── Allow ICMP (limited) ───────────────────────────────────
rule -A INPUT -p icmp --icmp-type echo-request -m limit \
     --limit 10/s --limit-burst 20 -j ACCEPT
rule -A INPUT -p icmp -j DROP

# ──────────────────────────────────────────────────────────────
# ANTI-SPOOFING via mangle / PREROUTING
# ──────────────────────────────────────────────────────────────
rule -t mangle -A PREROUTING -m conntrack --ctstate INVALID -j DROP
rule -t mangle -A PREROUTING -p tcp ! --syn -m conntrack --ctstate NEW -j DROP

# Block reserved/bogon source IPs
for bogon in 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 \
             169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.168.0.0/16 \
             198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 \
             224.0.0.0/3 240.0.0.0/4; do
    rule -t mangle -A PREROUTING -s "$bogon" -j DROP
done

# ──────────────────────────────────────────────────────────────
# TCP FLOOD PROTECTIONS
# ──────────────────────────────────────────────────────────────

# SYN Flood Protection (SYN cookies + rate limit)
sysctl -qw net.ipv4.tcp_syncookies=1
rule -t mangle -A PREROUTING -p tcp --syn \
     -m limit --limit 2000/s --limit-burst 3000 -j ACCEPT
rule -t mangle -A PREROUTING -p tcp --syn -j DROP

# Excessive SYN from single IP (TCP port 80/443)
rule -A INPUT -p tcp --dport "$HTTP_PORT" -m conntrack --ctstate NEW \
     -m limit --limit 100/s --limit-burst 200 -j ACCEPT
rule -A INPUT -p tcp --dport "$HTTP_PORT" -m conntrack --ctstate NEW -j DROP

rule -A INPUT -p tcp --dport "$WEB_PORT" -m conntrack --ctstate NEW \
     -m limit --limit 100/s --limit-burst 200 -j ACCEPT
rule -A INPUT -p tcp --dport "$WEB_PORT" -m conntrack --ctstate NEW -j DROP

# RST Flood
rule -t mangle -A PREROUTING -p tcp --tcp-flags RST RST \
     -m limit --limit 2/s --limit-burst 5 -j ACCEPT
rule -t mangle -A PREROUTING -p tcp --tcp-flags RST RST -j DROP

# FIN/URG/PSH (NULL/XMAS scans)
rule -t mangle -A PREROUTING -p tcp --tcp-flags FIN,URG,PSH FIN,URG,PSH -j DROP
rule -t mangle -A PREROUTING -p tcp --tcp-flags ALL NONE -j DROP
rule -t mangle -A PREROUTING -p tcp --tcp-flags ALL ALL -j DROP
rule -t mangle -A PREROUTING -p tcp --tcp-flags FIN,SYN FIN,SYN -j DROP
rule -t mangle -A PREROUTING -p tcp --tcp-flags SYN,RST SYN,RST -j DROP

# ──────────────────────────────────────────────────────────────
# UDP FLOOD PROTECTION
# ──────────────────────────────────────────────────────────────
rule -A INPUT -p udp -m limit --limit 100/s --limit-burst 200 -j ACCEPT
rule -A INPUT -p udp -j DROP

# ──────────────────────────────────────────────────────────────
# HTTP CONNECTION RATE LIMITING (per IP)
# ──────────────────────────────────────────────────────────────
# Allow max 50 new TCP connections per IP per 60 seconds
rule -A INPUT -p tcp --dport "$WEB_PORT" -m conntrack --ctstate NEW \
     -m recent --name http_flood --set
rule -A INPUT -p tcp --dport "$WEB_PORT" -m conntrack --ctstate NEW \
     -m recent --name http_flood --update --seconds 60 --hitcount 50 \
     -j LOG --log-prefix "WAF-HTTP-FLOOD: " --log-level 4
rule -A INPUT -p tcp --dport "$WEB_PORT" -m conntrack --ctstate NEW \
     -m recent --name http_flood --update --seconds 60 --hitcount 50 -j DROP

# ──────────────────────────────────────────────────────────────
# SSH BRUTE FORCE PROTECTION
# ──────────────────────────────────────────────────────────────
rule -A INPUT -p tcp --dport "$SSH_PORT" -m conntrack --ctstate NEW \
     -m recent --name ssh_brute --set
rule -A INPUT -p tcp --dport "$SSH_PORT" -m conntrack --ctstate NEW \
     -m recent --name ssh_brute --update --seconds 60 --hitcount 5 \
     -j LOG --log-prefix "WAF-SSH-BRUTE: " --log-level 4
rule -A INPUT -p tcp --dport "$SSH_PORT" -m conntrack --ctstate NEW \
     -m recent --name ssh_brute --update --seconds 60 --hitcount 5 -j DROP

# Optional: restrict SSH to management IP
if [[ -n "$TRUSTED_MGMT_IP" ]]; then
    rule -A INPUT -p tcp --dport "$SSH_PORT" -s "$TRUSTED_MGMT_IP" \
         -m conntrack --ctstate NEW -j ACCEPT
    rule -A INPUT -p tcp --dport "$SSH_PORT" -j DROP
else
    rule -A INPUT -p tcp --dport "$SSH_PORT" -m conntrack --ctstate NEW -j ACCEPT
fi

# ──────────────────────────────────────────────────────────────
# ALLOW WEB TRAFFIC (after all checks)
# ──────────────────────────────────────────────────────────────
rule -A INPUT -p tcp --dport "$HTTP_PORT"  -j ACCEPT
rule -A INPUT -p tcp --dport "$WEB_PORT"   -j ACCEPT

# ──────────────────────────────────────────────────────────────
# LOG & DROP EVERYTHING ELSE
# ──────────────────────────────────────────────────────────────
rule -A INPUT -m limit --limit 5/min -j LOG \
     --log-prefix "WAF-DROPPED: " --log-level 4
rule -A INPUT -j DROP

# ──────────────────────────────────────────────────────────────
# SYSCTL KERNEL HARDENING FOR DOS PROTECTION
# ──────────────────────────────────────────────────────────────
sysctl -qw net.ipv4.tcp_syncookies=1
sysctl -qw net.ipv4.tcp_max_syn_backlog=8192
sysctl -qw net.ipv4.tcp_synack_retries=2
sysctl -qw net.ipv4.tcp_syn_retries=3
sysctl -qw net.ipv4.tcp_fin_timeout=15
sysctl -qw net.ipv4.tcp_keepalive_time=300
sysctl -qw net.ipv4.tcp_keepalive_intvl=60
sysctl -qw net.ipv4.tcp_keepalive_probes=3
sysctl -qw net.ipv4.conf.all.rp_filter=1
sysctl -qw net.ipv4.conf.default.rp_filter=1
sysctl -qw net.ipv4.conf.all.accept_source_route=0
sysctl -qw net.ipv4.conf.all.accept_redirects=0
sysctl -qw net.ipv4.conf.all.send_redirects=0
sysctl -qw net.ipv4.conf.all.log_martians=1
sysctl -qw net.ipv4.icmp_echo_ignore_broadcasts=1
sysctl -qw net.ipv4.icmp_ignore_bogus_error_responses=1
sysctl -qw net.core.somaxconn=65535
sysctl -qw net.core.netdev_max_backlog=5000

# ── Save rules (persist across reboots) ───────────────────
if command -v netfilter-persistent &>/dev/null; then
    netfilter-persistent save
elif command -v iptables-save &>/dev/null; then
    iptables-save  > /etc/iptables/rules.v4
    ip6tables-save > /etc/iptables/rules.v6
fi

log "=== iptables DoS Protection Applied Successfully ==="
log "    HTTP port:  $HTTP_PORT"
log "    HTTPS port: $WEB_PORT"
log "    SSH port:   $SSH_PORT"
