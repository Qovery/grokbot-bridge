package main

import (
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

func TestSlugFoldsAccentsAndKeepsLettersAndDigits(t *testing.T) {
	for in, want := range map[string]string{"Romaric": "romaric", "Édouard": "edouard", "Anne-Sophie": "annesophie", "O'Brien 2": "obrien2", "": ""} {
		if got := slug(in, 15); got != want {
			t.Errorf("slug(%q) = %q, want %q", in, got, want)
		}
	}
	if got := slug("abcdefghijklmnopqrstuvwxyz", 15); len(got) != 15 {
		t.Errorf("slug did not cap the length: %q", got)
	}
}

func TestHandles(t *testing.T) {
	if NormHandle("  @Romaric_COS ") != "romaric_cos" {
		t.Error("NormHandle should trim, drop @ and lowercase")
	}
	for _, ok := range []string{"romaric_cos", "abc", "a_1_b"} {
		if ValidHandle(ok) != nil {
			t.Errorf("%q should be valid", ok)
		}
	}
	for _, bad := range []string{"ab", "has space", "dash-ed", "émile", strings.Repeat("a", 31)} {
		if ValidHandle(bad) == nil {
			t.Errorf("%q should be invalid", bad)
		}
	}
}

func TestOAuthRedirectsMustBeHTTPSOrLocalhost(t *testing.T) {
	for _, ok := range []string{"https://grok.example/cb", "http://localhost:3000/cb", "http://127.0.0.1/cb", "cursor://anysphere.cursor-mcp/oauth/callback", "vscode://vscode.github-authentication/did-authenticate"} {
		if !validRedirect(ok) {
			t.Errorf("%q should be allowed", ok)
		}
	}
	for _, bad := range []string{"http://evil.example/cb", "https://grok.example/cb#frag", "javascript:alert(1)", "data:text/html,x", "file:///etc/passwd", "grok.example/cb", ""} {
		if validRedirect(bad) {
			t.Errorf("%q should be refused", bad)
		}
	}
}

func TestConsentPageAllowsTheRedirectTarget(t *testing.T) {
	for redirect, want := range map[string]string{
		"https://grok.example/cb":                      "form-action 'self' https://grok.example;",
		"http://localhost:3000/cb":                     "form-action 'self' http://localhost:3000;",
		"cursor://anysphere.cursor-mcp/oauth/callback": "form-action 'self' cursor:;",
	} {
		if csp := consentCSP(redirect); !strings.Contains(csp, want) || !strings.Contains(csp, "frame-ancestors 'none'") {
			t.Errorf("%s: %q", redirect, csp)
		}
	}
}

func TestMailerCapsEmailsPerAddress(t *testing.T) {
	m := NewMailer("key", "bridge@example.com", "Bridge")
	for i := 0; i < mailsPerDay; i++ {
		if !m.allow("a@example.com") {
			t.Fatalf("email %d refused under the cap", i+1)
		}
	}
	if m.allow("a@example.com") {
		t.Fatal("the daily cap was not enforced")
	}
	if !m.allow("b@example.com") {
		t.Fatal("the cap leaked to another address")
	}
	if NewMailer("", "x@example.com", "") != nil || NewMailer("k", "", "") != nil {
		t.Fatal("the mailer should be off without a key and a sender")
	}
}

func TestChallengePointsToTheSignInMetadata(t *testing.T) {
	b := &Bridge{base: "https://bridge.example"}
	rec := httptest.NewRecorder()
	b.challenge(rec, "invalid_token")
	h := rec.Header().Get("www-authenticate")
	if rec.Code != 401 || !strings.Contains(h, `resource_metadata="https://bridge.example/.well-known/oauth-protected-resource"`) || !strings.Contains(h, `error="invalid_token"`) {
		t.Fatalf("challenge: %d %q", rec.Code, h)
	}
}

func TestAssetVersionIsAContentHash(t *testing.T) {
	if !regexp.MustCompile(`^[0-9a-f]{10}$`).MatchString(assetVersion) {
		t.Fatalf("asset version %q", assetVersion)
	}
}

func TestLLMSummaryIsCleanAndComplete(t *testing.T) {
	for _, want := range []string{"{BASE}/mcp", "{BASE}/start", "MIT", "Qovery team", "not affiliated", "Message text is never stored"} {
		if !strings.Contains(llmsTxt, want) {
			t.Errorf("llms.txt misses %q", want)
		}
	}
	if strings.Contains(llmsTxt, "—") {
		t.Error("llms.txt contains an em dash")
	}
}
