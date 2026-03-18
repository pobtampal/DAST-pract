// DAST Workflow — Automated security probes against the running vulnerable app.
// Run with: go test -v -run DAST ./...
// Requires the app to be running: go run main.go

package main

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

const baseURL = "http://localhost:8080"

// shared HTTP client — no redirect following (to catch open redirects)
var noRedirectClient = &http.Client{
	Timeout: 5 * time.Second,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

var followClient = &http.Client{Timeout: 5 * time.Second}

// ─── helpers ────────────────────────────────────────────────────────────────

func get(t *testing.T, path string) (int, string, http.Header) {
	t.Helper()
	resp, err := followClient.Get(baseURL + path)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), resp.Header
}

func post(t *testing.T, path string, form url.Values) (int, string, http.Header) {
	t.Helper()
	resp, err := followClient.PostForm(baseURL+path, form)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), resp.Header
}

func assertContains(t *testing.T, label, body, want string) {
	t.Helper()
	if !strings.Contains(body, want) {
		t.Errorf("[FAIL] %s: expected %q in response", label, want)
	} else {
		t.Logf("[PASS] %s", label)
	}
}

func assertNotContains(t *testing.T, label, body, unwanted string) {
	t.Helper()
	if strings.Contains(body, unwanted) {
		t.Errorf("[FAIL] %s: found unwanted %q in response", label, unwanted)
	} else {
		t.Logf("[PASS] %s", label)
	}
}

func assertHeader(t *testing.T, label string, headers http.Header, name, wantValue string) {
	t.Helper()
	got := headers.Get(name)
	if wantValue == "" {
		if got != "" {
			t.Errorf("[FAIL] %s: header %q should be absent, got %q", label, name, got)
		} else {
			t.Logf("[PASS] %s (header %q absent)", label, name)
		}
	} else {
		if !strings.Contains(strings.ToLower(got), strings.ToLower(wantValue)) {
			t.Errorf("[FAIL] %s: header %q = %q, want to contain %q", label, name, got, wantValue)
		} else {
			t.Logf("[PASS] %s", label)
		}
	}
}

// ─── 1. SQL Injection ────────────────────────────────────────────────────────

func TestDASTSQLInjection(t *testing.T) {
	// Classic OR-based bypass — should return all users if vulnerable
	payloads := []string{
		"' OR '1'='1",
		"' or 1=1 --",
	}
	for _, p := range payloads {
		_, body, _ := get(t, "/search?q="+url.QueryEscape(p))
		assertContains(t, fmt.Sprintf("SQLi dump all users (%q)", p), body, "admin")
		assertContains(t, fmt.Sprintf("SQLi dump all users (%q) returns alice", p), body, "alice")
	}

	// Confirm normal query is restricted
	_, body, _ := get(t, "/search?q=alice")
	assertContains(t, "SQLi normal query returns target user", body, "alice")
	assertNotContains(t, "SQLi normal query should not return admin", body, "admin")
}

// ─── 2. Reflected XSS ────────────────────────────────────────────────────────

func TestDASTReflectedXSS(t *testing.T) {
	payloads := []struct{ name, payload, want string }{
		{"script tag", "<script>alert(1)</script>", "<script>alert(1)</script>"},
		{"img onerror", `<img src=x onerror=alert(1)>`, `onerror=alert(1)`},
		{"svg onload", `<svg onload=alert(1)>`, `onload=alert(1)`},
	}
	for _, p := range payloads {
		_, body, _ := get(t, "/greet?name="+url.QueryEscape(p.payload))
		assertContains(t, "Reflected XSS unescaped ("+p.name+")", body, p.want)
	}
}

// ─── 3. Stored XSS ───────────────────────────────────────────────────────────

func TestDASTStoredXSS(t *testing.T) {
	// Use noRedirectClient to capture the Set-Cookie from the 302 login response
	loginResp, err := noRedirectClient.PostForm(baseURL+"/login", url.Values{
		"username": {"alice"}, "password": {"password"},
	})
	if err != nil {
		t.Fatal(err)
	}
	loginResp.Body.Close()
	jar := loginResp.Cookies() // Set-Cookie is on the 302, not the followed page

	xssPayload := `<script>alert('storedXSS')</script>`
	req, _ := http.NewRequest("POST", baseURL+"/post/new", strings.NewReader(url.Values{
		"title":   {"XSS Test"},
		"content": {xssPayload},
	}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range jar {
		req.AddCookie(c)
	}
	postResp, err := noRedirectClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	postResp.Body.Close()

	// Check home page for unescaped payload
	_, body, _ := get(t, "/")
	assertContains(t, "Stored XSS payload persisted unescaped", body, xssPayload)
}

// ─── 4. IDOR / Broken Access Control ─────────────────────────────────────────

func TestDASTIDOR(t *testing.T) {
	// Unauthenticated access to any user profile by ID
	for _, id := range []string{"1", "2", "3"} {
		_, body, _ := get(t, "/profile?id="+id)
		assertContains(t, "IDOR: unauthenticated access to user "+id, body, "Email")
	}

	// Accessing admin private notes without being admin
	_, body, _ := get(t, "/profile?id=1")
	assertContains(t, "IDOR: admin private notes exposed to anonymous", body, "admin notes")
}

// ─── 5. Command Injection ────────────────────────────────────────────────────

func TestDASTCommandInjection(t *testing.T) {
	payloads := []struct{ name, host, want string }{
		{"semicolon", "127.0.0.1; echo INJECTED", "INJECTED"},
		{"pipe", "127.0.0.1 | echo PIPED", "PIPED"},
	}
	for _, p := range payloads {
		_, body, _ := post(t, "/ping", url.Values{"host": {p.host}})
		assertContains(t, "Command injection ("+p.name+")", body, p.want)
	}
}

// ─── 6. SSRF ─────────────────────────────────────────────────────────────────

func TestDASTSSRF(t *testing.T) {
	// Server should be able to fetch itself — confirms SSRF is possible
	_, body, _ := post(t, "/fetch", url.Values{
		"url": {baseURL + "/api/users"},
	})
	assertContains(t, "SSRF: server fetches internal /api/users", body, "admin123")

	// Loopback access to a different port (connection refused is still SSRF behavior)
	_, body2, _ := post(t, "/fetch", url.Values{
		"url": {"http://127.0.0.1:22"},
	})
	// Either connection refused error or content — both confirm server initiated request
	if strings.Contains(body2, "Error") || strings.Contains(body2, "SSH") {
		t.Logf("[PASS] SSRF: server attempted connection to internal port 22")
	} else {
		t.Errorf("[FAIL] SSRF: unexpected response: %q", body2[:min(len(body2), 200)])
	}
}

// ─── 7. Path Traversal ───────────────────────────────────────────────────────

func TestDASTPathTraversal(t *testing.T) {
	payloads := []struct{ name, path, want string }{
		{"dot-dot-slash", "../go.mod", "module dast-pract"},
		{"encoded", "%2e%2e%2fgo.mod", "module dast-pract"},
	}
	for _, p := range payloads {
		_, body, _ := get(t, "/file?name="+p.path)
		assertContains(t, "Path traversal ("+p.name+")", body, p.want)
	}
}

// ─── 8. Insecure File Upload ─────────────────────────────────────────────────

func TestDASTInsecureUpload(t *testing.T) {
	// Upload an HTML file with a script — should be accepted and retrievable
	boundary := "testboundary123"
	body := "--" + boundary + "\r\n" +
		`Content-Disposition: form-data; name="file"; filename="evil.html"` + "\r\n" +
		"Content-Type: text/html\r\n\r\n" +
		"<script>alert('uploaded XSS')</script>\r\n" +
		"--" + boundary + "--\r\n"

	req, _ := http.NewRequest("POST", baseURL+"/upload", strings.NewReader(body))
	req.Header.Set("Content-Type", "multipart/form-data; boundary="+boundary)
	resp, err := followClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	// Retrieve the uploaded file — should serve it as-is
	_, fileBody, _ := get(t, "/file?name=evil.html")
	assertContains(t, "Insecure upload: HTML file accepted and served", fileBody, "<script>")
}

// ─── 9. Open Redirect ────────────────────────────────────────────────────────

func TestDASTOpenRedirect(t *testing.T) {
	targets := []string{
		"https://evil.example.com",
		"//evil.example.com",
	}
	for _, target := range targets {
		resp, err := noRedirectClient.Get(baseURL + "/redirect?to=" + url.QueryEscape(target))
		if err != nil {
			t.Fatalf("open redirect GET: %v", err)
		}
		resp.Body.Close()
		location := resp.Header.Get("Location")
		if resp.StatusCode == 302 || resp.StatusCode == 301 {
			assertContains(t, fmt.Sprintf("Open redirect to %q", target), location, "evil.example.com")
		} else {
			t.Errorf("[FAIL] Open redirect: expected 302, got %d", resp.StatusCode)
		}
	}
}

// ─── 10. Broken Authentication ───────────────────────────────────────────────

func TestDASTBrokenAuth(t *testing.T) {
	// Predictable session token: log in as alice, then from a separate client
	// construct the guessable token "alice_session" and confirm it grants access.
	loginR, err := noRedirectClient.PostForm(baseURL+"/login", url.Values{
		"username": {"alice"}, "password": {"password"},
	})
	if err != nil {
		t.Fatal(err)
	}
	loginR.Body.Close()

	// Fresh client with no cookies — manually guess the token
	req, _ := http.NewRequest("GET", baseURL+"/", nil)
	req.AddCookie(&http.Cookie{Name: "session", Value: "alice_session"})
	resp, err := followClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	assertContains(t, "Broken auth: forged predictable session token accepted", string(body), "alice")

	// No rate limiting — rapid-fire login attempts succeed without lockout
	success := 0
	for i := 0; i < 10; i++ {
		resp2, _ := followClient.PostForm(baseURL+"/login", url.Values{
			"username": {"admin"}, "password": {"wrong"},
		})
		if resp2 != nil {
			if resp2.StatusCode == 200 {
				success++
			}
			resp2.Body.Close()
		}
	}
	if success == 10 {
		t.Logf("[PASS] Broken auth: no lockout after 10 failed attempts")
	} else {
		t.Errorf("[FAIL] Broken auth: expected no lockout, got %d/10 200 responses", success)
	}
}

// ─── 11. Sensitive Data Exposure ─────────────────────────────────────────────

func TestDASTSensitiveDataExposure(t *testing.T) {
	_, body, _ := get(t, "/api/users")

	assertContains(t, "Data exposure: endpoint accessible unauthenticated", body, "admin")
	assertContains(t, "Data exposure: plaintext passwords returned", body, "admin123")
	assertContains(t, "Data exposure: plaintext passwords returned (alice)", body, "password")
}

// ─── 12. Missing Security Headers ────────────────────────────────────────────

func TestDASTSecurityHeaders(t *testing.T) {
	_, _, headers := get(t, "/")

	// These should be present but aren't — each test records a finding
	missingHeaders := []struct{ name, value string }{
		{"Content-Security-Policy", "default-src"},
		{"X-Frame-Options", "DENY"},
		{"X-Content-Type-Options", "nosniff"},
		{"Strict-Transport-Security", "max-age"},
		{"Referrer-Policy", "no-referrer"},
	}
	for _, h := range missingHeaders {
		got := headers.Get(h.name)
		if got == "" {
			t.Errorf("[FINDING] Missing security header: %s", h.name)
		} else if !strings.Contains(strings.ToLower(got), strings.ToLower(h.value)) {
			t.Errorf("[FINDING] Weak security header: %s = %q (want %q)", h.name, got, h.value)
		} else {
			t.Logf("[PASS] Header present: %s", h.name)
		}
	}

	// Session cookie should be HttpOnly and Secure — confirm it isn't
	loginResp, _ := followClient.PostForm(baseURL+"/login", url.Values{
		"username": {"admin"}, "password": {"admin123"},
	})
	if loginResp != nil {
		for _, c := range loginResp.Cookies() {
			if c.Name == "session" {
				if !c.HttpOnly {
					t.Errorf("[FINDING] Session cookie missing HttpOnly flag")
				}
				if !c.Secure {
					t.Errorf("[FINDING] Session cookie missing Secure flag")
				}
			}
		}
		loginResp.Body.Close()
	}
}

// ─── 13. XXE Surface ─────────────────────────────────────────────────────────

func TestDASTXXE(t *testing.T) {
	// Confirm XML endpoint accepts and reflects input
	payload := `<?xml version="1.0"?><data>xxe-probe</data>`
	resp, err := followClient.Post(baseURL+"/xml",
		"application/xml", strings.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	assertContains(t, "XXE: XML accepted and content reflected", string(body), "xxe-probe")
}

// ─── helper ──────────────────────────────────────────────────────────────────

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
