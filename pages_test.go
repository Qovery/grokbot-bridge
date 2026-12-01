package main

import (
	"encoding/json"
	"html/template"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

// publicSite serves the website without a database or sign-in, as a first
// visitor sees it.
func publicSite(t *testing.T) http.Handler {
	t.Helper()
	auth := &AuthConfig{BaseURL: "https://bridge.example", Secret: []byte("0123456789abcdef0123456789abcdef")}
	tpl := template.Must(template.New("").Funcs(funcs).ParseFS(templateFS, "templates/*.html"))
	br := &Bridge{auth: auth, base: auth.BaseURL, ttl: 24 * time.Hour}
	return (&App{auth: auth, tpl: tpl, base: auth.BaseURL, bridge: br}).routes()
}

func get(t *testing.T, h http.Handler, path string) (*http.Response, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
	res := rec.Result()
	body, _ := io.ReadAll(res.Body)
	return res, string(body)
}

var publicPages = []string{"/", "/start", "/use-cases", "/use-cases/founders", "/use-cases/investors", "/use-cases/chiefs-of-staff", "/use-cases/sales", "/security", "/pricing", "/terms", "/privacy"}

func TestPublicPagesHaveCompleteMetadata(t *testing.T) {
	h := publicSite(t)
	titles := map[string]bool{}
	for _, p := range publicPages {
		res, body := get(t, h, p)
		if res.StatusCode != 200 {
			t.Errorf("%s: status %d", p, res.StatusCode)
			continue
		}
		title := regexp.MustCompile(`<title>([^<]+)</title>`).FindStringSubmatch(body)
		desc := regexp.MustCompile(`<meta name="description" content="([^"]+)">`).FindStringSubmatch(body)
		switch {
		case title == nil || len(title[1]) > 70:
			t.Errorf("%s: missing or long title %v", p, title)
		case titles[title[1]]:
			t.Errorf("%s: duplicate title %q", p, title[1])
		case desc == nil || len(desc[1]) < 50 || len(desc[1]) > 170:
			t.Errorf("%s: description missing or of a poor length: %v", p, desc)
		}
		if title != nil {
			titles[title[1]] = true
		}
		for _, want := range []string{
			`<link rel="canonical" href="https://bridge.example` + p + `">`,
			`<meta property="og:image" content="https://bridge.example/assets/img/og.png">`,
			`<meta name="twitter:card" content="summary_large_image">`,
			`<html lang="en">`, `name="viewport"`, `rel="icon"`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("%s: missing %s", p, want)
			}
		}
		if n := strings.Count(body, "<h1"); n != 1 {
			t.Errorf("%s: %d h1 headings", p, n)
		}
		for _, img := range regexp.MustCompile(`<img[^>]*>`).FindAllString(body, -1) {
			if !strings.Contains(img, " alt=") {
				t.Errorf("%s: image without alt attribute: %s", p, img)
			}
		}
		if strings.Contains(body, "qovery.com/privacy") || strings.Contains(body, "qovery.com/terms") {
			t.Errorf("%s: links to Qovery's legal pages instead of the bridge's", p)
		}
		if strings.Contains(body, "—") {
			t.Errorf("%s: contains an em dash", p)
		}
	}
}

func TestPublicPagesSendSecurityHeaders(t *testing.T) {
	h := publicSite(t)
	for _, p := range publicPages {
		res, _ := get(t, h, p)
		csp := res.Header.Get("content-security-policy")
		if !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") || strings.Contains(csp, "unsafe-eval") {
			t.Errorf("%s: weak CSP %q", p, csp)
		}
		if res.Header.Get("x-content-type-options") != "nosniff" || res.Header.Get("strict-transport-security") == "" || res.Header.Get("referrer-policy") == "" {
			t.Errorf("%s: missing security headers", p)
		}
	}
}

func TestAssetsAreVersionedAndServed(t *testing.T) {
	h := publicSite(t)
	_, body := get(t, h, "/")
	links := regexp.MustCompile(`/assets/[a-z]+\.(?:css|js)\?v=([^"]+)`).FindAllStringSubmatch(body, -1)
	if len(links) < 3 {
		t.Fatalf("expected the stylesheets and scripts on the home page, got %v", links)
	}
	for _, l := range links {
		if l[1] != assetVersion {
			t.Errorf("%s is not versioned by content hash", l[0])
		}
		res, _ := get(t, h, l[0])
		if res.StatusCode != 200 {
			t.Errorf("%s: status %d", l[0], res.StatusCode)
		}
	}
	for _, p := range []string{"/assets/img/og.png", "/assets/img/apple-touch-icon.png", "/assets/logos/bridge-mark.svg"} {
		if res, _ := get(t, h, p); res.StatusCode != 200 {
			t.Errorf("%s: status %d", p, res.StatusCode)
		}
	}
}

func TestStructuredDataMatchesTheVisibleFAQ(t *testing.T) {
	_, body := get(t, publicSite(t), "/")
	m := regexp.MustCompile(`(?s)<script type="application/ld\+json">(.*?)</script>`).FindStringSubmatch(body)
	if m == nil {
		t.Fatal("no JSON-LD on the home page")
	}
	var ld struct {
		Graph []map[string]any `json:"@graph"`
	}
	if err := json.Unmarshal([]byte(m[1]), &ld); err != nil {
		t.Fatalf("JSON-LD does not parse: %v", err)
	}
	types := map[string]map[string]any{}
	for _, g := range ld.Graph {
		types[g["@type"].(string)] = g
	}
	for _, want := range []string{"WebSite", "Organization", "SoftwareApplication", "FAQPage"} {
		if types[want] == nil {
			t.Errorf("JSON-LD misses %s", want)
		}
	}
	visible := strings.Count(body, "<details><summary>")
	if faq, ok := types["FAQPage"]["mainEntity"].([]any); !ok || len(faq) != visible || visible == 0 {
		t.Errorf("FAQ in JSON-LD (%v) does not match the %d visible questions", types["FAQPage"]["mainEntity"], visible)
	}
}

func TestCrawlerFiles(t *testing.T) {
	h := publicSite(t)
	_, robots := get(t, h, "/robots.txt")
	for _, want := range []string{"Disallow: /app", "Disallow: /oauth/", "Disallow: /mcp", "Sitemap: https://bridge.example/sitemap.xml"} {
		if !strings.Contains(robots, want) {
			t.Errorf("robots.txt misses %q", want)
		}
	}
	_, sitemap := get(t, h, "/sitemap.xml")
	for _, p := range publicPages {
		if !strings.Contains(sitemap, "<loc>https://bridge.example"+p+"</loc>") {
			t.Errorf("sitemap misses %s", p)
		}
	}
	_, llms := get(t, h, "/llms.txt")
	if !strings.Contains(llms, "https://bridge.example/mcp") || strings.Contains(llms, "{BASE}") {
		t.Error("llms.txt does not carry the public URL")
	}
}

func TestUnknownPagesAre404(t *testing.T) {
	h := publicSite(t)
	for _, p := range []string{"/nope", "/preview/b2", "/wp-admin"} {
		if res, _ := get(t, h, p); res.StatusCode != 404 {
			t.Errorf("%s: status %d", p, res.StatusCode)
		}
	}
}

func TestEveryCallToActionSaysGetStarted(t *testing.T) {
	h := publicSite(t)
	for _, p := range publicPages {
		_, body := get(t, h, p)
		for _, m := range regexp.MustCompile(`class="btn[^"]*" href="/start">([^<]+)<`).FindAllStringSubmatch(body, -1) {
			if m[1] != "Get started" {
				t.Errorf("%s: a button to /start says %q", p, m[1])
			}
		}
	}
}
