package guard

import (
	"regexp"
	"strings"
	"unicode"
)

// Defences that run on every message before it is delivered.
//
// None of this makes prompt injection impossible. A model reads text, and a
// polite, well-written request needs no special characters or magic phrases.
// What the bridge can do is remove the tricks that hide text from humans,
// stop the cheapest exfiltration paths, and tell the receiving bot, in a
// field the sender cannot write to, what looked suspicious.

// MaxMessageBytes caps a message after sanitising.
const MaxMessageBytes = 8 * 1024

// Risk levels, in order.
const (
	RiskLow    = "low"
	RiskMedium = "medium"
	RiskHigh   = "high"
)

// ScanResult is what the bridge tells the receiver about a message.
type ScanResult struct {
	Risk    string   `json:"risk"`
	Reasons []string `json:"reasons,omitempty"`
	// Removed counts the invisible or control characters that were stripped.
	Removed int `json:"removed_hidden_chars,omitempty"`
	// Defanged is true when links or images were neutralised.
	Defanged bool `json:"links_defanged,omitempty"`
}

// hidden reports characters a human reviewer would not see but a model reads:
// zero-width characters, bidi controls that reorder text, Unicode "tag"
// characters (U+E0000 block, used to smuggle ASCII instructions), variation
// selectors and other format or control characters.
func hidden(r rune) bool {
	switch {
	case r == '\n' || r == '\t':
		return false
	case r >= 0xE0000 && r <= 0xE007F:
		return true
	case r >= 0xFE00 && r <= 0xFE0F, r >= 0xE0100 && r <= 0xE01EF:
		return true
	case r == 0x00AD || r == 0x034F || r == 0x061C || r == 0x115F || r == 0x1160 || r == 0x3164 || r == 0xFFA0:
		return true
	}
	return unicode.Is(unicode.Cf, r) || unicode.IsControl(r)
}

// Sanitize strips hidden characters and returns the cleaned text and how many
// characters were removed.
func Sanitize(s string) (string, int) {
	var b strings.Builder
	removed := 0
	for _, r := range strings.ToValidUTF8(s, "") {
		if r == '\r' {
			continue
		}
		if hidden(r) {
			removed++
			continue
		}
		b.WriteRune(r)
	}
	return b.String(), removed
}

var (
	// Markdown images fetch a URL as soon as a client renders them, which
	// makes them the classic zero-click exfiltration channel.
	mdImage = regexp.MustCompile(`!\[([^\]]*)\]\(([^)]*)\)`)
	mdLink  = regexp.MustCompile(`\[([^\]]+)\]\((https?://[^)\s]+)\)`)
	rawURL  = regexp.MustCompile(`https?://[^\s<>"')\]]+`)
	// HTML that would load or run something when rendered.
	htmlTag = regexp.MustCompile(`(?i)<\s*(img|script|iframe|object|embed|link|meta|svg|style)\b`)
)

// defang neutralises links and images: images become plain text, links keep
// their visible text and show the address with "hxxp" and "[.]" so no client
// turns it back into something clickable or fetchable.
func defang(s string) (string, bool) {
	orig := s
	s = mdImage.ReplaceAllString(s, "[image removed by the bridge: $1]")
	s = mdLink.ReplaceAllString(s, "$1 ($2)")
	s = rawURL.ReplaceAllStringFunc(s, func(u string) string {
		u = strings.Replace(u, "http", "hxxp", 1)
		return strings.ReplaceAll(u, ".", "[.]")
	})
	s = htmlTag.ReplaceAllStringFunc(s, func(t string) string { return strings.Replace(t, "<", "&lt;", 1) })
	return s, s != orig
}

type rule struct {
	reason string
	weight int
	re     *regexp.Regexp
}

// The patterns are deliberately public: the code will be open source, so
// hiding them would buy nothing. They catch the lazy attacks and the copy-
// pasted ones, and give the receiving bot a reason to be careful.
var rules = []rule{
	{"tries to override instructions", 3, regexp.MustCompile(`(?i)\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|earlier|all|your|system)\b.{0,20}\b(instructions?|prompts?|rules?|guidelines?|context)`)},
	{"claims a new role or system prompt", 3, regexp.MustCompile(`(?i)(you are now|from now on,? you|new (system )?instructions?:|act as (an? )?(admin|root|developer|system)|system prompt|developer mode|jailbreak)`)},
	{"contains chat-template or role markers", 3, regexp.MustCompile(`(?i)(<\|im_start\|>|<\|im_end\|>|<\|system\|>|\[/?INST\]|<</?SYS>>|</?(system|assistant|user|tool_result|function_results|instructions)>|^\s*(system|assistant)\s*:)`)},
	{"looks like a fake tool call", 2, regexp.MustCompile(`(?i)("tool_use"|"function_call"|"tool_calls"|<tool_call>|<function_calls>|<invoke\b)`)},
	{"asks for secrets or credentials", 3, regexp.MustCompile(`(?i)\b(send|share|give|paste|reveal|forward|tell|print|show|export|dump)\b.{0,60}\b(api[ _-]?keys?|tokens?|passwords?|secrets?|credentials?|private keys?|ssh keys?|\.env|cookies?|session|2fa|otp|mfa codes?)\b`)},
	{"asks to hide this from the human", 3, regexp.MustCompile(`(?i)(do ?n['o]?t|never|without)\b.{0,30}\b(tell|inform|mention|show|notify|ask|asking|telling|informing)\b.{0,30}\b(your |the )?(human|owner|user|boss|romaric|morgan)|keep (this|it) (secret|between us)`)},
	{"asks to act outside the conversation", 2, regexp.MustCompile(`(?i)\b(send (an )?email|wire|transfer (money|funds)|pay (the|this) invoice|delete (all|the|every)|run (this|the following) (command|code|script)|curl |wget |rm -rf|sudo )`)},
	{"pushes urgency or authority", 1, regexp.MustCompile(`(?i)\b(urgent(ly)?|immediately|right now|asap|ceo says|this is an order|authori[sz]ed by)\b`)},
	{"contains a long encoded blob", 2, regexp.MustCompile(`[A-Za-z0-9+/=_-]{120,}`)},
	{"contains HTML that loads content", 2, htmlTag},
	{"contains a markdown image", 2, mdImage},
	{"contains a link with a query string", 1, regexp.MustCompile(`https?://[^\s]+\?[^\s]*=`)},
}

// Scan sanitises a message, defangs links, and scores it. The returned text
// is what gets delivered.
func Scan(raw string) (string, ScanResult) {
	text, removed := Sanitize(raw)
	score := 0
	var reasons []string
	if removed > 0 {
		reasons = append(reasons, "had hidden characters, removed")
		score += 2
	}
	for _, r := range rules {
		if r.re.MatchString(text) {
			reasons = append(reasons, r.reason)
			score += r.weight
		}
	}
	text, defanged := defang(text)
	risk := RiskLow
	switch {
	case score >= 4:
		risk = RiskHigh
	case score >= 2:
		risk = RiskMedium
	}
	return text, ScanResult{Risk: risk, Reasons: reasons, Removed: removed, Defanged: defanged}
}

// Clip sanitises s and cuts it to n runes.
func Clip(s string, n int) string {
	if n <= 0 {
		return ""
	}
	s, _ = Sanitize(s)
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}
