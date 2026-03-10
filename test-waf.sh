#!/usr/bin/env bash
# ============================================================
# SafeLine WAF - Attack Test Suite
# Validates SQL injection blocking, rate limiting, and DoS
# Usage: bash test-waf.sh --target https://your-domain.com
# ============================================================
set -euo pipefail

TARGET="${TARGET:-https://localhost}"
PASS=0; FAIL=0; SKIP=0
RESULTS=()

log()   { echo -e "\033[36m[TEST]\033[0m  $*"; }
pass()  { echo -e "\033[32m  ✔ PASS\033[0m  $*"; ((PASS++)); }
fail()  { echo -e "\033[31m  ✗ FAIL\033[0m  $*"; ((FAIL++)); }
skip()  { echo -e "\033[33m  ⚠ SKIP\033[0m  $*"; ((SKIP++)); }

parse_args() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --target|-t) TARGET="$2"; shift 2 ;;
            *) shift ;;
        esac
    done
}
parse_args "$@"

check_blocked() {
    local desc="$1" url="$2"
    local status
    status=$(curl -sk -o /dev/null -w "%{http_code}" \
             --max-time 5 "$url" 2>/dev/null || echo "000")
    if [[ "$status" =~ ^(403|400|444)$ ]]; then
        pass "$desc (HTTP $status - blocked)"
    else
        fail "$desc (HTTP $status - NOT blocked!)"
    fi
}

check_allowed() {
    local desc="$1" url="$2"
    local status
    status=$(curl -sk -o /dev/null -w "%{http_code}" \
             --max-time 5 "$url" 2>/dev/null || echo "000")
    if [[ "$status" =~ ^(200|301|302|304)$ ]]; then
        pass "$desc (HTTP $status - allowed)"
    else
        fail "$desc (HTTP $status - unexpectedly blocked)"
    fi
}

echo ""
echo "╔═══════════════════════════════════════════════════╗"
echo "║       SafeLine WAF - Security Test Suite          ║"
echo "╠═══════════════════════════════════════════════════╣"
echo "║  Target: $TARGET"
echo "╚═══════════════════════════════════════════════════╝"
echo ""

# ──────────────────────────────────────────────────────────────
# TEST GROUP 1: SQL Injection Attacks
# ──────────────────────────────────────────────────────────────
log "Group 1: SQL Injection Attacks"

check_blocked "UNION SELECT injection" \
    "$TARGET/?id=1+UNION+SELECT+1,2,3--"

check_blocked "Boolean-based blind SQLi" \
    "$TARGET/?id=1+OR+1=1--"

check_blocked "Time-based blind SQLi (SLEEP)" \
    "$TARGET/?id=1;SLEEP(5)--"

check_blocked "Comment-based SQLi" \
    "$TARGET/?id=1'--"

check_blocked "INFORMATION_SCHEMA enumeration" \
    "$TARGET/?id=1+UNION+SELECT+table_name+FROM+information_schema.tables--"

check_blocked "Classic tautology" \
    "$TARGET/?username=admin'--&password=anything"

check_blocked "LOAD_FILE injection" \
    "$TARGET/?id=1+UNION+SELECT+LOAD_FILE('/etc/passwd')--"

check_blocked "INTO OUTFILE" \
    "$TARGET/?id=1+UNION+SELECT+'<?php system(\$_GET[cmd])?>'INTO+OUTFILE+'/var/www/html/shell.php'"

# ──────────────────────────────────────────────────────────────
# TEST GROUP 2: XSS Attacks
# ──────────────────────────────────────────────────────────────
log "Group 2: Cross-Site Scripting (XSS)"

check_blocked "Basic script tag XSS" \
    "$TARGET/?q=<script>alert(1)</script>"

check_blocked "IMG onerror XSS" \
    "$TARGET/?q=<img+src=x+onerror=alert(1)>"

check_blocked "JavaScript protocol XSS" \
    "$TARGET/?url=javascript:alert(document.cookie)"

check_blocked "SVG onload XSS" \
    "$TARGET/?q=<svg+onload=alert(1)>"

# ──────────────────────────────────────────────────────────────
# TEST GROUP 3: Path Traversal / LFI
# ──────────────────────────────────────────────────────────────
log "Group 3: Path Traversal / LFI"

check_blocked "Basic path traversal" \
    "$TARGET/?file=../../../../etc/passwd"

check_blocked "URL-encoded traversal" \
    "$TARGET/?file=%2e%2e%2f%2e%2e%2fetc%2fpasswd"

check_blocked "Double-encoded traversal" \
    "$TARGET/?file=%252e%252e%252fetc%252fpasswd"

# ──────────────────────────────────────────────────────────────
# TEST GROUP 4: Command Injection
# ──────────────────────────────────────────────────────────────
log "Group 4: Command Injection"

check_blocked "Pipe command injection" \
    "$TARGET/?cmd=ls|id"

check_blocked "Semicolon command injection" \
    "$TARGET/?host=127.0.0.1;cat+/etc/passwd"

check_blocked "Backtick injection" \
    "$TARGET/?name=\`id\`"

# ──────────────────────────────────────────────────────────────
# TEST GROUP 5: Bad User Agents (Scanners)
# ──────────────────────────────────────────────────────────────
log "Group 5: Malicious Scanner User Agents"

for agent in "sqlmap/1.7" "nikto/2.1" "nmap scripting engine" "masscan/1.3"; do
    status=$(curl -sk -o /dev/null -w "%{http_code}" \
             -A "$agent" --max-time 5 "$TARGET/" 2>/dev/null || echo "000")
    if [[ "$status" =~ ^(403|400|444)$ ]]; then
        pass "Bad UA blocked: $agent (HTTP $status)"
        ((PASS++))
    else
        fail "Bad UA NOT blocked: $agent (HTTP $status)"
        ((FAIL++))
    fi
done

# ──────────────────────────────────────────────────────────────
# TEST GROUP 6: Rate Limiting (DoS)
# ──────────────────────────────────────────────────────────────
log "Group 6: Rate Limiting / DoS Protection"

log "  Sending 60 rapid requests to test rate limiting..."
RATE_BLOCKED=0
for i in $(seq 1 60); do
    code=$(curl -sk -o /dev/null -w "%{http_code}" \
           --max-time 2 "$TARGET/" 2>/dev/null || echo "000")
    [[ "$code" == "429" ]] && ((RATE_BLOCKED++))
done

if [[ $RATE_BLOCKED -gt 0 ]]; then
    pass "Rate limiting triggered: $RATE_BLOCKED/60 requests blocked with 429"
else
    fail "Rate limiting NOT triggered after 60 rapid requests"
fi

# ──────────────────────────────────────────────────────────────
# TEST GROUP 7: Security Headers
# ──────────────────────────────────────────────────────────────
log "Group 7: Security Response Headers"

HEADERS=$(curl -sk -I --max-time 5 "$TARGET/" 2>/dev/null || echo "")
check_header() {
    local header="$1"
    if echo "$HEADERS" | grep -qi "$header"; then
        pass "Header present: $header"
        ((PASS++))
    else
        fail "Header MISSING: $header"
        ((FAIL++))
    fi
}

check_header "Strict-Transport-Security"
check_header "X-Frame-Options"
check_header "X-Content-Type-Options"
check_header "Content-Security-Policy"

# Server header should be hidden
if echo "$HEADERS" | grep -qi "^Server: nginx/[0-9]"; then
    fail "Server version exposed in header"
    ((FAIL++))
else
    pass "Server version hidden"
    ((PASS++))
fi

# ──────────────────────────────────────────────────────────────
# TEST GROUP 8: Legitimate Traffic (should pass)
# ──────────────────────────────────────────────────────────────
log "Group 8: Legitimate Requests (must NOT be blocked)"

check_allowed "Clean GET request" "$TARGET/"
check_allowed "Health check endpoint" "$TARGET/health"
check_allowed "Search with normal query" "$TARGET/search?q=hello+world"
check_allowed "GET with normal ID" "$TARGET/?id=42"

# ──────────────────────────────────────────────────────────────
# SUMMARY
# ──────────────────────────────────────────────────────────────
TOTAL=$((PASS + FAIL + SKIP))
echo ""
echo "╔═══════════════════════════════════════════════════╗"
echo "║               TEST RESULTS SUMMARY               ║"
echo "╠═══════════════════════════════════════════════════╣"
printf "║  %-10s %3d / %-3d tests\n" "PASSED:" "$PASS" "$TOTAL"
printf "║  %-10s %3d / %-3d tests\n" "FAILED:" "$FAIL" "$TOTAL"
[[ $SKIP -gt 0 ]] && printf "║  %-10s %3d\n" "SKIPPED:" "$SKIP"
echo "╠═══════════════════════════════════════════════════╣"
if [[ $FAIL -eq 0 ]]; then
    echo "║  ✔  ALL TESTS PASSED - WAF is operating correctly ║"
else
    echo "║  ✗  $FAIL TEST(S) FAILED - Review WAF configuration  ║"
fi
echo "╚═══════════════════════════════════════════════════╝"
echo ""

[[ $FAIL -eq 0 ]] && exit 0 || exit 1
