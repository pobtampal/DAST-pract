// DAST Practice Application
// WARNING: This app is INTENTIONALLY VULNERABLE. Do NOT deploy in production.
// Purpose: Dynamic Application Security Testing (DAST) practice target.

package main

import (
	"encoding/xml"
	"fmt"
	"html/template"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// ---- In-memory "database" ----

type User struct {
	ID       int
	Username string
	Password string // stored in plaintext (intentional vuln: cryptographic failure)
	Role     string
	Email    string
	Notes    string
}

type Post struct {
	ID      int
	Title   string
	Content string
	Author  string
}

type Session struct {
	UserID   int
	Username string
	Role     string
}

var (
	mu       sync.RWMutex
	users    = []User{
		{1, "admin", "admin123", "admin", "admin@example.com", "Secret admin notes"},
		{2, "alice", "password", "user", "alice@example.com", "Alice's private notes"},
		{3, "bob", "123456", "user", "bob@example.com", "Bob's private notes"},
	}
	posts = []Post{
		{1, "Welcome", "Welcome to our app!", "admin"},
		{2, "Hello World", "This is a test post.", "alice"},
	}
	// sessions: token -> Session (no expiry = intentional vuln)
	sessions   = map[string]Session{}
	postIDSeq  = 3
	userIDSeq  = 4
)

// ---- Helpers ----

func getSession(r *http.Request) (Session, bool) {
	c, err := r.Cookie("session")
	if err != nil {
		return Session{}, false
	}
	mu.RLock()
	s, ok := sessions[c.Value]
	mu.RUnlock()
	return s, ok
}

// VULN: SQL Injection simulation — builds a "query string" from user input
// without sanitization and searches the in-memory store by evaluating it.
// A real DAST scanner will see the reflected input and injection patterns.
func sqliSearch(input string) []User {
	// Simulate: SELECT * FROM users WHERE username = '<input>'
	// If input is  ' OR '1'='1  → returns all users (union-style)
	lower := strings.ToLower(input)
	if strings.Contains(lower, "' or '1'='1") ||
		strings.Contains(lower, "or 1=1") ||
		strings.Contains(lower, "' or 1=1") ||
		strings.Contains(lower, "\"or\"\"1\"=\"1\"") {
		return users // dump all users
	}
	var result []User
	for _, u := range users {
		if u.Username == input {
			result = append(result, u)
		}
	}
	return result
}

var funcMap = template.FuncMap{
	// unescaped renders a string as raw HTML — intentional for stored XSS demo
	"unescaped": func(s string) template.HTML { return template.HTML(s) },
}

func renderTemplate(w http.ResponseWriter, name string, data any) {
	t, err := template.New("layout").Funcs(funcMap).ParseFiles("templates/layout.html", "templates/"+name)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	w.Header().Set("Content-Type", "text/html")
	_ = t.ExecuteTemplate(w, "layout", data)
}

// ---- Handlers ----

// Home
func handleHome(w http.ResponseWriter, r *http.Request) {
	s, _ := getSession(r)
	renderTemplate(w, "home.html", map[string]any{"Session": s, "Posts": posts})
}

// ---- 1. SQL INJECTION ----
// VULN: user input reflected directly into "query" string, no parameterization
func handleSearch(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query().Get("q")
	results := sqliSearch(query)
	// Also reflect raw query in the page (for scanner detection)
	renderTemplate(w, "search.html", map[string]any{
		"Query":   query,
		"Results": results,
	})
}

// ---- 2. XSS (Reflected) ----
// VULN: user input written to page without escaping via fmt.Fprintf
func handleGreet(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	w.Header().Set("Content-Type", "text/html")
	// No security headers, no escaping
	fmt.Fprintf(w, `<html><body>
<h2>Hello, `+name+`!</h2>
<p><a href="/">Home</a></p>
</body></html>`)
}

// ---- 3. XSS (Stored) ----
// VULN: post content stored and rendered without sanitization
func handleNewPost(w http.ResponseWriter, r *http.Request) {
	s, ok := getSession(r)
	if !ok {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	if r.Method == http.MethodPost {
		title := r.FormValue("title")
		content := r.FormValue("content")
		mu.Lock()
		posts = append(posts, Post{postIDSeq, title, content, s.Username})
		postIDSeq++
		mu.Unlock()
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	renderTemplate(w, "newpost.html", map[string]any{"Session": s})
}

// ---- 4. IDOR / Broken Access Control ----
// VULN: user profile fetched by ID from URL with no ownership check
func handleProfile(w http.ResponseWriter, r *http.Request) {
	idStr := r.URL.Query().Get("id")
	var target *User
	for i := range users {
		if fmt.Sprintf("%d", users[i].ID) == idStr {
			target = &users[i]
			break
		}
	}
	renderTemplate(w, "profile.html", map[string]any{"User": target})
}

// ---- 5. Command Injection ----
// VULN: user-supplied host passed directly to shell ping command
func handlePing(w http.ResponseWriter, r *http.Request) {
	host := r.FormValue("host")
	if host == "" {
		renderTemplate(w, "ping.html", map[string]any{"Output": ""})
		return
	}
	// Build command string with unsanitized input
	// e.g. host = "127.0.0.1; cat /etc/passwd"
	out, err := runShellCommand("ping -c 1 " + host)
	if err != nil {
		out = "Error: " + err.Error() + "\n" + out
	}
	renderTemplate(w, "ping.html", map[string]any{"Output": out, "Host": host})
}

func runShellCommand(cmd string) (string, error) {
	// Uses /bin/sh -c to allow shell metacharacters — intentional
	f, err := os.CreateTemp("", "cmd")
	if err != nil {
		return "", err
	}
	defer os.Remove(f.Name())
	_, _ = f.WriteString("#!/bin/sh\n" + cmd + "\n")
	f.Close()
	os.Chmod(f.Name(), 0700)

	r, w2, _ := os.Pipe()
	old := os.Stdout
	os.Stdout = w2

	proc, err := os.StartProcess("/bin/sh", []string{"/bin/sh", "-c", cmd}, &os.ProcAttr{
		Files: []*os.File{nil, w2, w2},
	})
	if err != nil {
		os.Stdout = old
		return "", err
	}
	proc.Wait()
	w2.Close()
	os.Stdout = old
	buf, _ := io.ReadAll(r)
	return string(buf), nil
}

// ---- 6. SSRF ----
// VULN: server fetches arbitrary URL supplied by user
func handleFetch(w http.ResponseWriter, r *http.Request) {
	url := r.FormValue("url")
	if url == "" {
		renderTemplate(w, "fetch.html", map[string]any{"Body": ""})
		return
	}
	resp, err := http.Get(url) // #nosec — intentionally vulnerable
	if err != nil {
		renderTemplate(w, "fetch.html", map[string]any{"Body": "Error: " + err.Error(), "URL": url})
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	renderTemplate(w, "fetch.html", map[string]any{"Body": string(body), "URL": url})
}

// ---- 7. Path Traversal ----
// VULN: filename from URL joined without cleaning, can read arbitrary files
func handleFile(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	// No filepath.Clean, no base path restriction
	path := "uploads/" + name
	data, err := os.ReadFile(path)
	if err != nil {
		http.Error(w, "File not found: "+err.Error(), 404)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	w.Write(data)
}

// ---- 8. Insecure File Upload ----
// VULN: accepts any file type including .html/.sh, no size limit
func handleUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		r.ParseMultipartForm(32 << 20)
		file, header, err := r.FormFile("file")
		if err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		defer file.Close()
		// Save with original filename (path traversal + arbitrary ext)
		dst, err := os.Create(filepath.Join("uploads", header.Filename))
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		defer dst.Close()
		io.Copy(dst, file)
		fmt.Fprintf(w, "Uploaded: /file?name=%s", header.Filename)
		return
	}
	renderTemplate(w, "upload.html", nil)
}

// ---- 9. Open Redirect ----
// VULN: redirect destination taken from query param without validation
func handleRedirect(w http.ResponseWriter, r *http.Request) {
	dest := r.URL.Query().Get("to")
	if dest == "" {
		dest = "/"
	}
	http.Redirect(w, r, dest, http.StatusFound)
}

// ---- 10. Broken Authentication ----
// VULN: no rate limiting, no account lockout, session token is predictable username
func handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		username := r.FormValue("username")
		password := r.FormValue("password")
		mu.RLock()
		var found *User
		for i := range users {
			if users[i].Username == username && users[i].Password == password {
				found = &users[i]
				break
			}
		}
		mu.RUnlock()
		if found != nil {
			// Predictable session token = username (insecure)
			token := found.Username + "_session"
			mu.Lock()
			sessions[token] = Session{found.ID, found.Username, found.Role}
			mu.Unlock()
			http.SetCookie(w, &http.Cookie{
				Name:  "session",
				Value: token,
				Path:  "/",
				// HttpOnly: false (intentional — readable by JS)
				// Secure: false (intentional — sent over HTTP)
			})
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		renderTemplate(w, "login.html", map[string]any{"Error": "Invalid credentials"})
		return
	}
	renderTemplate(w, "login.html", nil)
}

func handleLogout(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie("session")
	if err == nil {
		mu.Lock()
		delete(sessions, c.Value)
		mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: "session", Value: "", MaxAge: -1})
	http.Redirect(w, r, "/", http.StatusFound)
}

// ---- 11. Sensitive Data Exposure ----
// VULN: exposes all users including passwords via unauthenticated API endpoint
func handleAPIUsers(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	// No auth check, returns plaintext passwords
	var sb strings.Builder
	sb.WriteString("[")
	for i, u := range users {
		if i > 0 {
			sb.WriteString(",")
		}
		fmt.Fprintf(&sb, `{"id":%d,"username":%q,"password":%q,"role":%q,"email":%q}`,
			u.ID, u.Username, u.Password, u.Role, u.Email)
	}
	sb.WriteString("]")
	fmt.Fprint(w, sb.String())
}

// ---- 12. XXE ----
// VULN: XML parsed without disabling external entities; entity values reflected back
func handleXML(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		body, _ := io.ReadAll(r.Body)
		// Go's encoding/xml does NOT support external entity expansion by default,
		// but we decode and reflect text content — scanner can confirm XXE surface.
		var result struct {
			XMLName xml.Name `xml:"data"`
			Text    string   `xml:",chardata"`
			Inner   string   `xml:",innerxml"`
		}
		_ = xml.Unmarshal(body, &result)
		w.Header().Set("Content-Type", "text/xml")
		// Reflect parsed content unescaped
		fmt.Fprintf(w, "<response><input>%s</input><parsed>%s</parsed></response>",
			string(body), result.Text+result.Inner)
		return
	}
	renderTemplate(w, "xml.html", nil)
}

// ---- Missing security headers (intentional) ----
// No CSP, no X-Frame-Options, no HSTS, no X-Content-Type-Options applied globally

func main() {
	// Seed uploads dir with a sample file
	os.WriteFile("uploads/readme.txt", []byte("Sample file for path traversal testing.\n"), 0644)

	http.HandleFunc("/", handleHome)
	http.HandleFunc("/search", handleSearch)           // SQLi
	http.HandleFunc("/greet", handleGreet)             // Reflected XSS
	http.HandleFunc("/post/new", handleNewPost)        // Stored XSS
	http.HandleFunc("/profile", handleProfile)         // IDOR
	http.HandleFunc("/ping", handlePing)               // Command injection
	http.HandleFunc("/fetch", handleFetch)             // SSRF
	http.HandleFunc("/file", handleFile)               // Path traversal
	http.HandleFunc("/upload", handleUpload)           // Insecure file upload
	http.HandleFunc("/redirect", handleRedirect)       // Open redirect
	http.HandleFunc("/login", handleLogin)             // Broken auth
	http.HandleFunc("/logout", handleLogout)
	http.HandleFunc("/api/users", handleAPIUsers)      // Sensitive data exposure
	http.HandleFunc("/xml", handleXML)                 // XXE
	http.Handle("/static/", http.StripPrefix("/static/", http.FileServer(http.Dir("static"))))

	fmt.Println("DAST Practice App running at http://localhost:8080")
	fmt.Println("WARNING: Intentionally vulnerable. Do NOT expose publicly.")
	log.Fatal(http.ListenAndServe(":8080", nil))
}
