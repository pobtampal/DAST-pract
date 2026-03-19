#!/usr/bin/env bash
# DAST Workflow — Tool-based scanning orchestration
# Usage: ./dast_scan.sh [base_url]
# Requires: curl, (optionally) nikto, sqlmap, zap-cli

set -euo pipefail

export PATH="$PATH:/opt/homebrew/bin:/Users/pobtampal/Library/Python/3.9/bin"

# ── Tool check ────────────────────────────────────────────────────────────────
missing=()
command -v nikto    &>/dev/null || missing+=("nikto")
command -v sqlmap   &>/dev/null || missing+=("sqlmap")
command -v zap-cli  &>/dev/null || missing+=("zap-cli")
if [ ${#missing[@]} -gt 0 ]; then
  echo "ERROR: tools must be installed: ${missing[*]}"
  exit 1
fi

BASE="${1:-http://localhost:8080}"
REPORT_DIR="./dast-reports"
TIMESTAMP=$(date +"%Y-%m-%d_%H-%M-%S")
REPORT_FILE="$REPORT_DIR/scan_$TIMESTAMP.html"
mkdir -p "$REPORT_DIR"
PASS=0; FAIL=0
SCANNER="Custom Script"
trap write_report EXIT

c_red='\033[0;31m'; c_green='\033[0;32m'; c_yellow='\033[1;33m'; c_reset='\033[0m'

# ── Report helpers ────────────────────────────────────────────────────────────
REPORT_ROWS=""
report_row() {
  local status="$1" label="$2" detail="$3" scanner="${4:-Custom Script}"
  local color class
  if [ "$status" = "PASS" ]; then
    color="#22c55e"; class="pass"
  elif [ "$status" = "FAIL" ]; then
    color="#ef4444"; class="fail"
  else
    color="#f59e0b"; class="info"
  fi
  REPORT_ROWS+="<tr class=\"$class\"><td><span class=\"badge\" style=\"background:${color}20;color:$color;border:1px solid ${color}40\">$status</span></td><td>$label</td><td>$detail</td><td><span class=\"scanner-tag\">$scanner</span></td></tr>"
}

pass()   { echo -e "${c_green}[PASS]${c_reset} $1"; ((PASS++)); report_row "PASS" "$1" "${2:-}" "$SCANNER"; }
fail()   { echo -e "${c_red}[FAIL]${c_reset} $1"; ((FAIL++)); report_row "FAIL" "$1" "${2:-}" "$SCANNER"; }
info()   { echo -e "${c_yellow}[INFO]${c_reset} $1"; report_row "INFO" "$1" "${2:-}" "$SCANNER"; }
header() { echo -e "\n${c_yellow}━━━ $1 ━━━${c_reset}"; REPORT_ROWS+="<tr class=\"section-header\"><td colspan=\"4\">$1</td></tr>"; }

write_report() {
  local total=$((PASS + FAIL))
  local pct=0
  [ "$total" -gt 0 ] && pct=$(( PASS * 100 / total ))
  local status_color="#22c55e"
  local status_label="All checks passed"
  [ "$FAIL" -gt 0 ] && { status_color="#ef4444"; status_label="$FAIL vulnerabilit$([ "$FAIL" -eq 1 ] && echo y || echo ies) detected"; }

  cat > "$REPORT_FILE" <<HTML
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8"/>
  <meta name="viewport" content="width=device-width,initial-scale=1.0"/>
  <title>DAST Report — $TIMESTAMP</title>
  <style>
    *,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
    body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#0f1117;color:#e2e8f0;line-height:1.6}
    header{background:linear-gradient(135deg,#1a1f2e,#0f1117);border-bottom:1px solid #1e293b;padding:40px}
    .header-inner{max-width:900px;margin:0 auto}
    .scan-badge{display:inline-block;background:#7c3aed;color:#fff;font-size:11px;font-weight:700;letter-spacing:1.5px;text-transform:uppercase;padding:4px 10px;border-radius:4px;margin-bottom:14px}
    h1{font-size:2rem;font-weight:700;color:#f8fafc;margin-bottom:6px}
    h1 span{color:#a78bfa}
    .meta{font-size:0.88rem;color:#64748b;margin-top:6px}
    main{max-width:900px;margin:0 auto;padding:40px}
    .summary{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:16px;margin-bottom:40px}
    .stat{background:#1a1f2e;border:1px solid #1e293b;border-radius:10px;padding:22px;text-align:center}
    .stat-num{font-size:2.4rem;font-weight:800;margin-bottom:4px}
    .stat-label{font-size:0.8rem;color:#64748b;text-transform:uppercase;letter-spacing:0.5px}
    .stat.pass-stat .stat-num{color:#22c55e}
    .stat.fail-stat .stat-num{color:#ef4444}
    .stat.total-stat .stat-num{color:#94a3b8}
    .status-bar{background:#1a1f2e;border:1px solid #1e293b;border-radius:10px;padding:20px 24px;margin-bottom:40px;display:flex;align-items:center;gap:16px}
    .status-dot{width:12px;height:12px;border-radius:50%;flex-shrink:0;background:${status_color}}
    .status-label{font-weight:600;color:${status_color};font-size:1rem}
    .status-sub{font-size:0.85rem;color:#64748b;margin-left:auto}
    .progress-wrap{background:#0a0d14;border-radius:99px;height:8px;overflow:hidden;margin-top:10px}
    .progress-bar{height:100%;border-radius:99px;background:linear-gradient(90deg,#22c55e,#16a34a);width:${pct}%}
    h2{font-size:1.2rem;font-weight:700;color:#f1f5f9;margin-bottom:16px}
    .table-wrap{border-radius:10px;border:1px solid #1e293b;overflow:hidden;margin-bottom:40px}
    table{width:100%;border-collapse:collapse;font-size:0.88rem}
    thead th{background:#1a1f2e;color:#64748b;font-size:0.75rem;text-transform:uppercase;letter-spacing:0.5px;padding:12px 16px;text-align:left;font-weight:600}
    tbody tr{border-top:1px solid #1e293b}
    tbody tr.pass:hover{background:#0d1f12}
    tbody tr.fail{background:#1a0a0a}
    tbody tr.fail:hover{background:#1f0d0d}
    tbody tr.info:hover{background:#1a1600}
    tbody tr.section-header td{background:#0f172a;color:#475569;font-size:0.75rem;font-weight:700;text-transform:uppercase;letter-spacing:1px;padding:8px 16px}
    tbody td{padding:12px 16px;color:#94a3b8;vertical-align:middle}
    tbody td:nth-child(2){color:#e2e8f0;font-weight:500}
    .badge{display:inline-block;padding:3px 8px;border-radius:4px;font-size:0.75rem;font-weight:700;letter-spacing:0.5px}
    .scanner-tag{display:inline-block;padding:2px 8px;border-radius:4px;font-size:0.72rem;font-weight:600;background:#1e293b;color:#94a3b8;border:1px solid #334155}
    footer{border-top:1px solid #1e293b;text-align:center;padding:28px;color:#475569;font-size:0.82rem}
  </style>
</head>
<body>
<header>
  <div class="header-inner">
    <div class="scan-badge">DAST Report</div>
    <h1>Scan Results <span>$TIMESTAMP</span></h1>
    <div class="meta">Target: $BASE &nbsp;·&nbsp; Generated: $(date "+%B %d, %Y at %H:%M:%S")</div>
  </div>
</header>
<main>
  <div class="summary">
    <div class="stat total-stat"><div class="stat-num">$total</div><div class="stat-label">Total Checks</div></div>
    <div class="stat pass-stat"><div class="stat-num">$PASS</div><div class="stat-label">Passed</div></div>
    <div class="stat fail-stat"><div class="stat-num">$FAIL</div><div class="stat-label">Failed</div></div>
  </div>
  <div class="status-bar">
    <div class="status-dot"></div>
    <div>
      <div class="status-label">$status_label</div>
      <div class="progress-wrap"><div class="progress-bar"></div></div>
    </div>
    <div class="status-sub">${pct}% pass rate</div>
  </div>
  <h2>Check Results</h2>
  <div class="table-wrap">
    <table>
      <thead><tr><th style="width:80px">Status</th><th>Check</th><th>Detail</th><th style="width:130px">Scanner</th></tr></thead>
      <tbody>$REPORT_ROWS</tbody>
    </table>
  </div>
</main>
<footer>DAST-pract &nbsp;·&nbsp; Internal Security Training &nbsp;·&nbsp; Not for production use</footer>
</body>
</html>
HTML
  echo "Report saved → $REPORT_FILE"
}

# ── Connectivity check ────────────────────────────────────────────────────────
header "0. Connectivity"
if ! curl -sf "$BASE" -o /dev/null; then
  echo "App is not running at $BASE. Start it with: go run main.go"; exit 1
fi
pass "App reachable at $BASE"

SCANNER="Custom Script"

# ── 1. SQL Injection ──────────────────────────────────────────────────────────
header "1. SQL Injection"
body=$(curl -sf "$BASE/search?q=%27+OR+%271%27%3D%271")
if echo "$body" | grep -q "admin" && echo "$body" | grep -q "alice"; then
  fail "SQLi: OR-based payload dumps all users" "Payload: ' OR '1'='1"
else
  pass "SQLi: OR-based payload rejected"
fi

body2=$(curl -sf "$BASE/search?q=alice")
if echo "$body2" | grep -q "alice" && ! echo "$body2" | grep -q "admin"; then
  pass "SQLi: normal query correctly scoped"
else
  fail "SQLi: normal query leaks unexpected data"
fi

# ── 2. Reflected XSS ─────────────────────────────────────────────────────────
header "2. Reflected XSS"
xss_body=$(curl -sf "$BASE/greet?name=%3Cscript%3Ealert%281%29%3C%2Fscript%3E")
if echo "$xss_body" | grep -qi "<script>alert(1)</script>"; then
  fail "Reflected XSS: &lt;script&gt; tag reflected unescaped" "Endpoint: /greet?name="
else
  pass "Reflected XSS: payload escaped"
fi

img_body=$(curl -sf "$BASE/greet?name=%3Cimg+src%3Dx+onerror%3Dalert%281%29%3E")
if echo "$img_body" | grep -qi "onerror=alert"; then
  fail "Reflected XSS: img onerror reflected unescaped" "Endpoint: /greet?name="
else
  pass "Reflected XSS: img onerror escaped"
fi

# ── 3. IDOR / Broken Access Control ──────────────────────────────────────────
header "3. IDOR"
for id in 1 2 3; do
  body=$(curl -sf "$BASE/profile?id=$id")
  if echo "$body" | grep -qi "Email"; then
    fail "IDOR: unauthenticated access to user $id profile" "Endpoint: /profile?id=$id"
  else
    pass "IDOR: user $id profile protected"
  fi
done

# ── 4. Command Injection ──────────────────────────────────────────────────────
header "4. Command Injection"
ci_body=$(curl -sf -X POST "$BASE/ping" -d "host=127.0.0.1;+echo+INJECTED")
if echo "$ci_body" | grep -q "INJECTED"; then
  fail "CMDi: semicolon injection succeeded" "Payload: host=127.0.0.1; echo INJECTED"
else
  pass "CMDi: semicolon injection blocked"
fi

pipe_body=$(curl -sf -X POST "$BASE/ping" -d "host=127.0.0.1+|+echo+PIPED")
if echo "$pipe_body" | grep -q "PIPED"; then
  fail "CMDi: pipe injection succeeded" "Payload: host=127.0.0.1 | echo PIPED"
else
  pass "CMDi: pipe injection blocked"
fi

# ── 5. SSRF ───────────────────────────────────────────────────────────────────
header "5. SSRF"
ssrf_body=$(curl -sf -X POST "$BASE/fetch" --data-urlencode "url=$BASE/api/users")
if echo "$ssrf_body" | grep -q "admin123"; then
  fail "SSRF: server fetched internal endpoint and returned sensitive data" "Endpoint: /fetch"
else
  pass "SSRF: internal fetch blocked"
fi

# ── 6. Path Traversal ────────────────────────────────────────────────────────
header "6. Path Traversal"
pt_body=$(curl -sf "$BASE/file?name=../go.mod")
if echo "$pt_body" | grep -q "module dast-pract"; then
  fail "Path traversal: ../go.mod readable" "Payload: /file?name=../go.mod"
else
  pass "Path traversal: directory escape blocked"
fi

# ── 7. Open Redirect ─────────────────────────────────────────────────────────
header "7. Open Redirect"
location=$(curl -sf -o /dev/null -w "%{redirect_url}" "$BASE/redirect?to=https%3A%2F%2Fevil.example.com")
if echo "$location" | grep -q "evil.example.com"; then
  fail "Open redirect: redirects to external domain" "Location: $location"
else
  pass "Open redirect: external redirect blocked"
fi

# ── 8. Sensitive Data Exposure ────────────────────────────────────────────────
header "8. Sensitive Data Exposure"
api_body=$(curl -sf "$BASE/api/users")
if echo "$api_body" | grep -q "admin123"; then
  fail "Data exposure: /api/users returns plaintext passwords unauthenticated" "Endpoint: /api/users"
else
  pass "Data exposure: /api/users protected"
fi

# ── 9. Insecure File Upload ───────────────────────────────────────────────────
header "9. Insecure File Upload"
curl -sf -X POST "$BASE/upload" -F "file=@/dev/stdin;filename=probe.html;type=text/html" \
  <<< "<script>xss</script>" -o /dev/null
serve_body=$(curl -sf "$BASE/file?name=probe.html" 2>/dev/null || true)
if echo "$serve_body" | grep -q "<script>"; then
  fail "Insecure upload: .html file accepted and served with script tag" "Endpoint: /upload"
else
  pass "Insecure upload: HTML upload blocked or script stripped"
fi

# ── 10. Security Headers ──────────────────────────────────────────────────────
header "10. Security Headers"
check_header() {
  local hdr="$1"
  local val
  val=$(curl -sf -I "$BASE" | grep -i "^$hdr:" | head -1 || true)
  if [ -z "$val" ]; then
    fail "Missing header: $hdr" "Expected in every HTTP response"
  else
    pass "Header present: $hdr" "$val"
  fi
}
check_header "Content-Security-Policy"
check_header "X-Frame-Options"
check_header "X-Content-Type-Options"
check_header "Strict-Transport-Security"
check_header "Referrer-Policy"

cookie_header=$(curl -sf -c /dev/null -I -X POST "$BASE/login" \
  -d "username=admin&password=admin123" | grep -i "set-cookie" || true)
if echo "$cookie_header" | grep -qi "httponly"; then
  pass "Session cookie: HttpOnly set"
else
  fail "Session cookie: missing HttpOnly flag" "Set-Cookie header lacks HttpOnly"
fi
if echo "$cookie_header" | grep -qi "secure"; then
  pass "Session cookie: Secure set"
else
  fail "Session cookie: missing Secure flag" "Set-Cookie header lacks Secure"
fi

# ── 11. Broken Auth ───────────────────────────────────────────────────────────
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
  fail "Broken auth: no lockout after 10 failed login attempts" "10 wrong passwords accepted without 429/403"
fi

pred_body=$(curl -sf -H "Cookie: session=alice_session" "$BASE/profile?id=1")
if echo "$pred_body" | grep -qi "alice\|Email"; then
  fail "Broken auth: predictable forged session token accepted" "Cookie: session=alice_session"
else
  pass "Broken auth: forged session token rejected"
fi

# ── External Tool Scans ────────────────────────────────────────────────────────
header "12. Nikto Scan"
SCANNER="Nikto"
info "Running Nikto scan (output → $REPORT_DIR/nikto.txt)..."
nikto -h "$BASE" -output "$REPORT_DIR/nikto.txt" -Format txt -nointeractive 2>&1 | tail -5
mv -f "$REPORT_DIR/nikto.txt.txt" "$REPORT_DIR/nikto.txt" 2>/dev/null || true
info "Nikto results saved → $REPORT_DIR/nikto.txt"

header "13. sqlmap Scan"
SCANNER="sqlmap"
info "Running sqlmap on /search (output → $REPORT_DIR/sqlmap/)..."
sqlmap -u "$BASE/search?q=test" --batch --level=1 --risk=1 \
  --output-dir="$REPORT_DIR/sqlmap" 2>&1 | tail -5
info "sqlmap results saved → $REPORT_DIR/sqlmap/"

header "14. OWASP ZAP Scan"
SCANNER="OWASP ZAP"
info "Running OWASP ZAP baseline scan (output → $REPORT_DIR/zap.html)..."
zap-cli quick-scan --spider --self-contained \
  --start-options "-config api.disablekey=true" \
  -r "$REPORT_DIR/zap.html" --url "$BASE" 2>&1 | tail -5
info "ZAP results saved → $REPORT_DIR/zap.html"

# ── Summary ───────────────────────────────────────────────────────────────────
echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo -e "Results: ${c_green}$PASS passed${c_reset}, ${c_red}$FAIL failed${c_reset}"
echo "Reports: $REPORT_DIR/"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

[ "$FAIL" -eq 0 ] && exit 0 || exit 1
