#!/usr/bin/env bash
# ============================================================
# SafeLine WAF - Full Deployment Script
# Installs: NGINX + ModSecurity v3 + OWASP CRS + Fail2ban
# Target: Ubuntu 22.04 / Debian 12
# Usage:  sudo bash deploy-waf.sh [--domain your-domain.com]
# ============================================================
set -euo pipefail

DOMAIN="${DOMAIN:-localhost}"
BACKEND_HOST="${BACKEND_HOST:-127.0.0.1}"
BACKEND_PORT="${BACKEND_PORT:-8080}"
LOG_DIR="/var/log/waf"
MODSEC_DIR="/etc/nginx/modsecurity"
CRS_VERSION="3.3.5"

log()  { echo -e "\033[32m[DEPLOY]\033[0m $*"; }
warn() { echo -e "\033[33m[WARN]\033[0m $*"; }
err()  { echo -e "\033[31m[ERROR]\033[0m $*" >&2; exit 1; }

[[ $EUID -ne 0 ]] && err "Must be run as root"

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --domain) DOMAIN="$2"; shift 2 ;;
            --backend) BACKEND_HOST="$2"; shift 2 ;;
            --backend-port) BACKEND_PORT="$2"; shift 2 ;;
            *) warn "Unknown arg: $1"; shift ;;
        esac
    done
}
parse_args "$@"

# ──────────────────────────────────────────────────────────────
# STEP 1: System Update & Dependencies
# ──────────────────────────────────────────────────────────────
log "Step 1/8: Updating system packages..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq \
    build-essential git curl wget libpcre3 libpcre3-dev \
    libssl-dev libgd-dev zlib1g-dev libxml2-dev libyajl-dev \
    lua5.3 liblua5.3-dev pkgconf autoconf automake libtool \
    fail2ban ufw certbot python3-certbot-nginx \
    jq logrotate

# ──────────────────────────────────────────────────────────────
# STEP 2: Install NGINX with ModSecurity Module
# ──────────────────────────────────────────────────────────────
log "Step 2/8: Installing NGINX + ModSecurity..."

# Add NGINX official repo
curl -s https://nginx.org/keys/nginx_signing.key | apt-key add -
echo "deb http://nginx.org/packages/ubuntu $(lsb_release -cs) nginx" \
    > /etc/apt/sources.list.d/nginx.list
apt-get update -qq
apt-get install -y -qq nginx nginx-module-modsecurity || {
    # Fallback: build ModSecurity from source
    warn "Package install failed, building ModSecurity from source..."
    apt-get install -y -qq nginx
    git clone --depth 1 -b v3/master \
        https://github.com/SpiderLabs/ModSecurity /tmp/modsecurity
    cd /tmp/modsecurity
    git submodule init && git submodule update
    ./build.sh && ./configure --prefix=/usr/local \
        --enable-examples=no --enable-standalone-module=no
    make -j"$(nproc)" && make install
    cd -
}

# ──────────────────────────────────────────────────────────────
# STEP 3: Install OWASP Core Rule Set (CRS)
# ──────────────────────────────────────────────────────────────
log "Step 3/8: Installing OWASP CRS v${CRS_VERSION}..."
mkdir -p "$MODSEC_DIR/crs"
wget -q "https://github.com/coreruleset/coreruleset/archive/v${CRS_VERSION}.tar.gz" \
    -O /tmp/crs.tar.gz
tar -xzf /tmp/crs.tar.gz -C /tmp
cp -r /tmp/coreruleset-${CRS_VERSION}/rules "$MODSEC_DIR/crs/"
cp /tmp/coreruleset-${CRS_VERSION}/crs-setup.conf.example \
   "$MODSEC_DIR/crs/crs-setup.conf"

# ──────────────────────────────────────────────────────────────
# STEP 4: Copy WAF Configurations
# ──────────────────────────────────────────────────────────────
log "Step 4/8: Deploying WAF configuration files..."

# ModSecurity main config
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

cp "$PROJECT_ROOT/configs/modsecurity/modsecurity.conf" \
   "$MODSEC_DIR/modsecurity.conf"

# NGINX WAF virtual host (substitute domain + backend)
sed -e "s/your-domain.com/$DOMAIN/g" \
    -e "s/127.0.0.1:8080/$BACKEND_HOST:$BACKEND_PORT/g" \
    "$PROJECT_ROOT/configs/nginx/waf-nginx.conf" \
    > /etc/nginx/nginx.conf

# ──────────────────────────────────────────────────────────────
# STEP 5: SSL Certificate
# ──────────────────────────────────────────────────────────────
log "Step 5/8: Configuring SSL..."
if [[ "$DOMAIN" == "localhost" ]]; then
    warn "Using self-signed cert for localhost..."
    mkdir -p /etc/ssl/{certs,private}
    openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
        -keyout /etc/ssl/private/your-domain.key \
        -out    /etc/ssl/certs/your-domain.crt \
        -subj "/CN=localhost/O=SafeLine-WAF/C=US" 2>/dev/null
else
    log "Obtaining Let's Encrypt cert for $DOMAIN..."
    certbot certonly --nginx -d "$DOMAIN" --non-interactive \
        --agree-tos -m "admin@$DOMAIN" || warn "Certbot failed - check DNS"
    ln -sf "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" \
           /etc/ssl/certs/your-domain.crt
    ln -sf "/etc/letsencrypt/live/$DOMAIN/privkey.pem" \
           /etc/ssl/private/your-domain.key
fi

# DH params
[[ -f /etc/ssl/certs/dhparam.pem ]] || \
    openssl dhparam -out /etc/ssl/certs/dhparam.pem 2048 2>/dev/null

# ──────────────────────────────────────────────────────────────
# STEP 6: Apply iptables DoS Protections
# ──────────────────────────────────────────────────────────────
log "Step 6/8: Applying iptables DoS/DDoS protections..."
bash "$PROJECT_ROOT/scripts/waf/iptables-dos-protection.sh"

# ──────────────────────────────────────────────────────────────
# STEP 7: Configure Fail2Ban
# ──────────────────────────────────────────────────────────────
log "Step 7/8: Configuring Fail2ban..."

cat > /etc/fail2ban/jail.d/waf.conf << 'EOF'
[DEFAULT]
bantime  = 3600
findtime = 600
maxretry = 5
action   = iptables-allports[name=%(__name__)s, protocol=all]

[nginx-http-auth]
enabled  = true
port     = http,https
logpath  = /var/log/nginx/waf-access.log
maxretry = 5

[nginx-dos]
enabled  = true
port     = http,https
filter   = nginx-dos
logpath  = /var/log/nginx/waf-access.log
maxretry = 200
findtime = 60
bantime  = 3600

[nginx-sqli]
enabled  = true
port     = http,https
filter   = nginx-sqli
logpath  = /var/log/modsec/audit.log
maxretry = 3
bantime  = 86400

[nginx-xss]
enabled  = true
port     = http,https
filter   = nginx-xss
logpath  = /var/log/modsec/audit.log
maxretry = 3
bantime  = 86400
EOF

# Fail2ban filter for DoS (HTTP flood)
cat > /etc/fail2ban/filter.d/nginx-dos.conf << 'EOF'
[Definition]
failregex = ^<HOST> -.* "(GET|POST|HEAD|PUT|DELETE).*HTTP.*" (429|444) .*$
ignoreregex =
EOF

# Fail2ban filter for SQLi via ModSecurity log
cat > /etc/fail2ban/filter.d/nginx-sqli.conf << 'EOF'
[Definition]
failregex = \[client <HOST>\].*SQL Injection
ignoreregex =
EOF

cat > /etc/fail2ban/filter.d/nginx-xss.conf << 'EOF'
[Definition]
failregex = \[client <HOST>\].*XSS
ignoreregex =
EOF

systemctl enable fail2ban
systemctl restart fail2ban

# ──────────────────────────────────────────────────────────────
# STEP 8: Logging, Rotation & Start Services
# ──────────────────────────────────────────────────────────────
log "Step 8/8: Setting up logging & starting services..."

mkdir -p "$LOG_DIR" /var/log/modsec /tmp/modsec /tmp/modsec-data
chown -R www-data:www-data /tmp/modsec /tmp/modsec-data

cat > /etc/logrotate.d/safeline-waf << 'EOF'
/var/log/nginx/waf-*.log /var/log/modsec/*.log {
    daily
    rotate 30
    compress
    delaycompress
    missingok
    notifempty
    sharedscripts
    postrotate
        nginx -s reopen
    endscript
}
EOF

# Validate NGINX config
nginx -t && log "NGINX config OK"

# Enable and start
systemctl enable nginx
systemctl restart nginx

log ""
log "╔══════════════════════════════════════════════╗"
log "║  SafeLine WAF Deployment Complete!           ║"
log "╠══════════════════════════════════════════════╣"
log "║  Domain:   https://$DOMAIN"
log "║  Backend:  $BACKEND_HOST:$BACKEND_PORT"
log "║  WAF Mode: Detection + Prevention (On)       ║"
log "║  CRS:      OWASP v$CRS_VERSION                        ║"
log "╚══════════════════════════════════════════════╝"
log ""
log "  Logs: /var/log/nginx/waf-access.log"
log "        /var/log/modsec/audit.log"
log ""
log "  Test SQL injection blocking:"
log "  curl -k 'https://$DOMAIN/?id=1+UNION+SELECT+1,2,3--'"
