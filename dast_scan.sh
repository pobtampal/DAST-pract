#!/usr/bin/env bash
# DAST Workflow — Tool-based scanning orchestration
# Usage: ./dast_scan.sh [base_url]
# Requires: curl, (optionally) nikto, sqlmap, zap-cli

set -euo pipefail

BASE="${1:-http://localhost:8080}"
REPORT_DIR="./dast-reports"
mkdir -p "$REPORT_DIR"
PASS=0; FAIL=0

c_red='\033[0;31m'; c_green='\033[0;32m'; c_yellow='\033[1;33m'; c_reset='\033[0m'
pass() { echo -e "${c_green}[PASS]${c_reset} $1"; ((PASS++)); }
fail() { echo -e "${c_red}[FAIL]${c_reset} $1"; ((FAIL++)); }
info() { echo -e "${c_yellow}[INFO]${c_reset} $1"; }
header() { echo -e "\n${c_yellow}━━━ $1 ━━━${c_reset}"; }

# ── Connectivity check ──────────────────────────────────────────────────────
header "0. Connectivity"
if ! curl -sf "$BASE" -o /dev/null; then
  echo "App is not running at $BASE. Start it with: go run main.go"; exit 1
fi
pass "App reachable at $BASE"

# ── 1. SQL Injection ────────────────────────────────────────────────────────
header "1. SQL Injection"
body=$(curl -sf "$BASE/search?q=%27+OR+%271%27%3D%271")
if echo "$body" | grep -q "admin" && echo "$body" | grep -q "alice"; then
  fail "SQLi: OR-based payload dumps all users"
else
  pass "SQLi: OR-based payload rejected"
fi

body2=$(curl -sf "$BASE/search?q=alice")
if echo "$body2" | grep -q "alice" && ! echo "$body2" | grep -q "admin"; then
  pass "SQLi: normal query correctly scoped"
else
  fail "SQLi: normal query leaks unexpected data"
fi

# ── 2. Reflected XSS ────────────────────────────────────────────────────────
header "2. Reflected XSS"
xss_body=$(curl -sf "$BASE/greet?name=%3Cscript%3Ealert%281%29%3C%2Fscript%3E")
if echo "$xss_body" | grep -qi "<script>alert(1)</script>"; then
  fail "Reflected XSS: <script> tag reflected unescaped"
else
  pass "Reflected XSS: payload escaped"
fi

img_body=$(curl -sf "$BASE/greet?name=%3Cimg+src%3Dx+onerror%3Dalert%281%29%3E")
if echo "$img_body" | grep -qi "onerror=alert"; then
  fail "Reflected XSS: img onerror reflected unescaped"
else
  pass "Reflected XSS: img onerror escaped"
fi

# ── 3. IDOR / Broken Access Control ─────────────────────────────────────────
header "3. IDOR"
for id in 1 2 3; do
  body=$(curl -sf "$BASE/profile?id=$id")
  if echo "$body" | grep -qi "Email"; then
    fail "IDOR: unauthenticated access to user $id profile"
  else
    pass "IDOR: user $id profile protected"
  fi
done

# ── 4. Command Injection ─────────────────────────────────────────────────────
header "4. Command Injection"
ci_body=$(curl -sf -X POST "$BASE/ping" -d "host=127.0.0.1;+echo+INJECTED")
if echo "$ci_body" | grep -q "INJECTED"; then
  fail "CMDi: semicolon injection succeeded"
else
  pass "CMDi: semicolon injection blocked"
fi

pipe_body=$(curl -sf -X POST "$BASE/ping" -d "host=127.0.0.1+|+echo+PIPED")
if echo "$pipe_body" | grep -q "PIPED"; then
  fail "CMDi: pipe injection succeeded"
else
  pass "CMDi: pipe injection blocked"
fi

# ── 5. SSRF ──────────────────────────────────────────────────────────────────
header "5. SSRF"
ssrf_body=$(curl -sf -X POST "$BASE/fetch" --data-urlencode "url=$BASE/api/users")
if echo "$ssrf_body" | grep -q "admin123"; then
  fail "SSRF: server fetched internal endpoint and returned sensitive data"
else
  pass "SSRF: internal fetch blocked"
fi

# ── 6. Path Traversal ────────────────────────────────────────────────────────
header "6. Path Traversal"
pt_body=$(curl -sf "$BASE/file?name=../go.mod")
if echo "$pt_body" | grep -q "module dast-pract"; then
  fail "Path traversal: ../go.mod readable"
else
  pass "Path traversal: directory escape blocked"
fi

# ── 7. Open Redirect ─────────────────────────────────────────────────────────
header "7. Open Redirect"
location=$(curl -sf -o /dev/null -w "%{redirect_url}" "$BASE/redirect?to=https%3A%2F%2Fevil.example.com")
if echo "$location" | grep -q "evil.example.com"; then
  fail "Open redirect: redirects to external domain $location"
else
  pass "Open redirect: external redirect blocked"
fi

# ── 8. Sensitive Data Exposure ───────────────────────────────────────────────
header "8. Sensitive Data Exposure"
api_body=$(curl -sf "$BASE/api/users")
if echo "$api_body" | grep -q "admin123"; then
  fail "Data exposure: /api/users returns plaintext passwords unauthenticated"
else
  pass "Data exposure: /api/users protected"
fi

# ── 9. Insecure File Upload ───────────────────────────────────────────────────
header "9. Insecure File Upload"
curl -sf -X POST "$BASE/upload" -F "file=@/dev/stdin;filename=probe.html;type=text/html" \
  <<< "<script>xss</script>" -o /dev/null
serve_body=$(curl -sf "$BASE/file?name=probe.html" 2>/dev/null || true)
if echo "$serve_body" | grep -q "<script>"; then
  fail "Insecure upload: .html file accepted and served with script tag"
else
  pass "Insecure upload: HTML upload blocked or script stripped"
fi

# ── 10. Security Headers ─────────────────────────────────────────────────────
header "10. Security Headers"
check_header() {
  local hdr="$1"
  local val
  val=$(curl -sf -I "$BASE" | grep -i "^$hdr:" | head -1)
  if [ -z "$val" ]; then
    fail "Missing header: $hdr"
  else
    pass "Header present: $hdr: $val"
  fi
}
check_header "Content-Security-Policy"
check_header "X-Frame-Options"
check_header "X-Content-Type-Options"
check_header "Strict-Transport-Security"
check_header "Referrer-Policy"

# Check session cookie flags
cookie_header=$(curl -sf -c /dev/null -I -X POST "$BASE/login" \
  -d "username=admin&password=admin123" | grep -i "set-cookie" || true)
if echo "$cookie_header" | grep -qi "httponly"; then
  pass "Session cookie: HttpOnly set"
else
  fail "Session cookie: missing HttpOnly flag"
fi
if echo "$cookie_header" | grep -qi "secure"; then
  pass "Session cookie: Secure set"
else
  fail "Session cookie: missing Secure flag"
fi

# ── 11. Broken Auth — no rate limiting ───────────────────────────────────────
header "11. Broken Auth"
lockout=false
for i in $(seq 1 10); do
  code=$(curl -sf -o /dev/null -w "%{http_code}" -X POST "$BASE/login" \
    -d "username=admin&password=wrongpassword$i")
  if [ "$code" == "429" ] || [ "$code" == "403" ]; then
    lockout=true; break
  fi
done
if $lockout; then
  pass "Broken auth: rate limiting / lockout active after repeated failures"
else
  fail "Broken auth: no lockout after 10 failed login attempts"
fi

# Predictable session token
pred_body=$(curl -sf -H "Cookie: session=alice_session" "$BASE/profile?id=1")
if echo "$pred_body" | grep -qi "alice\|Email"; then
  fail "Broken auth: predictable forged session token accepted"
else
  pass "Broken auth: forged session token rejected"
fi

# ── Optional: Tool-based scans (if installed) ────────────────────────────────
header "Optional: External Tools"

if command -v nikto &>/dev/null; then
  info "Running Nikto scan (output → $REPORT_DIR/nikto.txt)..."
  nikto -h "$BASE" -output "$REPORT_DIR/nikto.txt" -Format txt -nointeractive 2>&1 | tail -5
else
  info "nikto not installed — skip (brew install nikto)"
fi

if command -v sqlmap &>/dev/null; then
  info "Running sqlmap on /search (output → $REPORT_DIR/sqlmap/)..."
  sqlmap -u "$BASE/search?q=test" --batch --level=1 --risk=1 \
    --output-dir="$REPORT_DIR/sqlmap" 2>&1 | tail -5
else
  info "sqlmap not installed — skip (pip install sqlmap)"
fi

if command -v zap-cli &>/dev/null; then
  info "Running OWASP ZAP baseline scan (output → $REPORT_DIR/zap.html)..."
  zap-cli quick-scan --spider --self-contained \
    --start-options "-config api.disablekey=true" \
    -r "$REPORT_DIR/zap.html" "$BASE" 2>&1 | tail -5
else
  info "zap-cli not installed — skip (see https://www.zaproxy.org/)"
fi

# ── Summary ──────────────────────────────────────────────────────────────────
echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo -e "Results: ${c_green}$PASS passed${c_reset}, ${c_red}$FAIL failed${c_reset}"
echo "Reports: $REPORT_DIR/"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

[ "$FAIL" -eq 0 ] && exit 0 || exit 1
