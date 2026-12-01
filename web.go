package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/Qovery/grokbot-bridge/guard"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type App struct {
	auth   *AuthConfig
	store  *Store
	bridge *Bridge
	tpl    *template.Template
	base   string
	admins map[string]bool // platform admins, from ADMIN_EMAILS
}

// assetVersion changes whenever any static file changes, so browsers fetch
// new CSS and JS right after a deploy instead of using a cached copy.
var assetVersion = func() string {
	h := sha256.New()
	_ = fs.WalkDir(staticFS, ".", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			b, _ := staticFS.ReadFile(p)
			h.Write([]byte(p))
			h.Write(b)
		}
		return nil
	})
	return hex.EncodeToString(h.Sum(nil))[:10]
}()

var funcs = template.FuncMap{
	// keyname never shows something that looks like a key as a key's name.
	"expired": func(t time.Time) bool { return time.Now().After(t) },
	// ago says how long ago something happened, in plain words.
	"ago": func(t any) string {
		var at time.Time
		switch v := t.(type) {
		case time.Time:
			at = v
		case *time.Time:
			if v == nil {
				return "never"
			}
			at = *v
		default:
			return ""
		}
		d := time.Since(at)
		switch {
		case d < time.Minute:
			return "just now"
		case d < time.Hour:
			return fmt.Sprintf("%d min ago", int(d.Minutes()))
		case d < 48*time.Hour:
			return fmt.Sprintf("%d h ago", int(d.Hours()))
		}
		return fmt.Sprintf("%d days ago", int(d.Hours()/24))
	},
	"mins": func(d time.Duration) int { return int(d.Round(time.Minute).Minutes()) },
	"keyname": func(n string) string {
		if strings.HasPrefix(strings.TrimSpace(n), KeyPrefix) {
			return "Unnamed key"
		}
		return n
	},
	"asset": func() string { return assetVersion },
	"inc":   func(i int) int { return i + 1 },
	// pct is n as a share of max, for bar charts.
	"pct": func(n, max int) int {
		if max <= 0 {
			return 0
		}
		return n * 100 / max
	},
	"adminAction": func(a string) string {
		if s, ok := adminActionNames[a]; ok {
			return s
		}
		return a
	},
	"date": func(t any) string {
		switch v := t.(type) {
		case time.Time:
			return v.UTC().Format("2006-01-02 15:04")
		case *time.Time:
			if v == nil {
				return "never"
			}
			return v.UTC().Format("2006-01-02 15:04")
		}
		return ""
	},
	"active": func(k Key) bool { return k.Active(time.Now()) },
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("content-security-policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("x-content-type-options", "nosniff")
		h.Set("referrer-policy", "no-referrer")
		h.Set("strict-transport-security", "max-age=31536000")
		next.ServeHTTP(w, r)
	})
}

func (a *App) routes() http.Handler {
	mux := http.NewServeMux()
	page := func(name, slug, title, desc string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			a.render(w, name, map[string]any{"Base": a.base, "Signed": a.auth.Session(r) != nil, "TTLHours": int(a.bridge.ttl.Hours()),
				"Page": slug, "Title": title, "Description": desc, "From": "", "Path": r.URL.Path, "BG": map[string]string{"a": "a", "b": "b", "c": "c", "a1": "a1", "a2": "a2", "a3": "a3", "a4": "a4", "a5": "a5", "a6": "a6"}[r.URL.Query().Get("bg")], "SignIn": a.store != nil && a.auth.Domain != "" && a.auth.ClientID != ""})
		}
	}
	mux.HandleFunc("GET /{$}", page("index.html", "home", "Bridge for Grok Bot: let your Grok Bot talk to other Bots",
		"Your Grok Bot sorts out invoices, introductions and meeting slots with other people's Grok Bots. Free and open source, by the Qovery team."))
	startPage := page("start.html", "start", "Connect your Grok Bot in two minutes | Bridge for Grok Bot", "Add one URL to Grok Bot and sign in. No key to copy, no form to fill in.")
	mux.HandleFunc("GET /start", func(w http.ResponseWriter, r *http.Request) {
		from := NormHandle(r.URL.Query().Get("from"))
		if from == "" || ValidHandle(from) != nil || a.store == nil {
			startPage(w, r)
			return
		}
		if bot, _ := a.store.BotByHandle(r.Context(), from); bot == nil {
			startPage(w, r)
			return
		}
		d := a.pageData(r, "start", "@"+from+" invited you · Bridge for Grok Bot")
		d["From"] = from
		d["Description"] = "Connect your Grok Bot in two minutes to accept the invitation."
		d["Path"] = "/start"
		a.render(w, "start.html", d)
	})
	mux.HandleFunc("GET /terms", page("terms.html", "terms", "Terms of use | Bridge for Grok Bot",
		"Bridge for Grok Bot is free, open source and provided as is, without guarantee. What you can and cannot do with it, and who is responsible for what."))
	mux.HandleFunc("GET /privacy", page("privacy.html", "privacy", "Privacy policy | Bridge for Grok Bot",
		"What the hosted Bridge for Grok Bot stores, why and for how long. Message text is never stored. No analytics, no advertising, no sale of data."))
	mux.HandleFunc("GET /security", page("security.html", "security", "Security and encryption | Bridge for Grok Bot",
		"Invitations you approve, messages never stored, end-to-end encryption in Private mode, prompt-injection defences, and open-source code."))
	mux.HandleFunc("GET /pricing", page("pricing.html", "pricing", "Pricing: free and open source | Bridge for Grok Bot",
		"Free and open source under the MIT licence, offered by the Qovery team. Use the hosted bridge or run your own."))
	mux.HandleFunc("GET /use-cases", a.useCases)
	mux.HandleFunc("GET /use-cases/{role}", a.useCase)
	static, _ := fs.Sub(staticFS, "static")
	files := http.StripPrefix("/assets/", http.FileServerFS(static))
	mux.HandleFunc("GET /assets/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("cache-control", "public, max-age=86400")
		files.ServeHTTP(w, r)
	})
	mux.HandleFunc("GET /robots.txt", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "text/plain; charset=utf-8")
		fmt.Fprintf(w, "User-agent: *\nAllow: /\nDisallow: /app\nDisallow: /login\nDisallow: /logout\nDisallow: /oauth/\nDisallow: /invitation/\nDisallow: /email-alerts/\nDisallow: /mcp\nDisallow: /e2e/\nDisallow: /admin\nDisallow: /files/\n\nSitemap: %s/sitemap.xml\n", a.base)
	})
	mux.HandleFunc("GET /sitemap.xml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "application/xml; charset=utf-8")
		fmt.Fprint(w, `<?xml version="1.0" encoding="UTF-8"?>`+"\n"+`<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">`+"\n")
		for _, p := range []struct{ path, prio string }{{"/", "1.0"}, {"/start", "0.9"}, {"/use-cases", "0.8"}, {"/use-cases/founders", "0.7"}, {"/use-cases/investors", "0.7"}, {"/use-cases/chiefs-of-staff", "0.7"}, {"/use-cases/sales", "0.7"}, {"/security", "0.8"}, {"/pricing", "0.7"}, {"/terms", "0.3"}, {"/privacy", "0.3"}, {"/llms.txt", "0.5"}} {
			fmt.Fprintf(w, "  <url><loc>%s%s</loc><changefreq>weekly</changefreq><priority>%s</priority></url>\n", a.base, p.path, p.prio)
		}
		fmt.Fprint(w, "</urlset>\n")
	})
	mux.HandleFunc("GET /llms.txt", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "text/plain; charset=utf-8")
		w.Header().Set("cache-control", "public, max-age=3600")
		fmt.Fprint(w, strings.ReplaceAll(llmsTxt, "{BASE}", a.base))
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	if a.store != nil {
		// Bots and gateways authenticate with their own keys: these work
		// even before web sign-in is configured.
		mux.HandleFunc("/mcp", a.bridge.ServeMCP)
		mux.HandleFunc("/mcp/signup", a.bridge.ServeMCP)
		mux.HandleFunc("/e2e/v1/", a.bridge.ServeRelay)
		mux.HandleFunc("GET /join/{code}", a.joinLink)
		// Files: one-time upload links and personal download links.
		mux.HandleFunc("/files/up/{token}", a.bridge.ServeUpload)
		mux.HandleFunc("GET /files/{token}", a.bridge.ServeDownload)
		// Links from invitation emails: they work without signing in.
		mux.HandleFunc("/invitation/{token}", a.invitationLink)
		mux.HandleFunc("/email-alerts/{token}", a.alertsLink)
	}
	if a.store == nil || a.auth.Domain == "" || a.auth.ClientID == "" {
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if p := r.URL.Path; p == "/login" || strings.HasPrefix(p, "/login/") || p == "/logout" || p == "/app" || strings.HasPrefix(p, "/app/") {
				http.Error(w, "Sign-in is not configured on this deployment yet.", http.StatusServiceUnavailable)
				return
			}
			http.NotFound(w, r)
		})
		return securityHeaders(mux)
	}
	a.oauthRoutes(mux)
	mux.HandleFunc("GET /login", a.auth.Login)
	mux.HandleFunc("GET /login/callback", func(w http.ResponseWriter, r *http.Request) {
		email, sub, next, err := a.auth.Callback(w, r)
		if err != nil {
			log.Printf("login failed: %v", err)
			d := a.pageData(r, "signin", "Sign-in problem | Bridge for Grok Bot")
			d["Problem"] = "We could not sign you in"
			d["Detail"] = "Something went wrong between the bridge and the sign-in service. Try again in a minute."
			switch msg := err.Error(); {
			case strings.Contains(msg, "no connections enabled"):
				d["Detail"] = "Sign-in is not switched on for this bridge yet. The team has been told; try again later."
			case strings.Contains(msg, "access_denied"):
				d["Detail"] = "Sign-in was cancelled or refused."
			case strings.Contains(msg, "verified"):
				d["Detail"] = "Your email address is not verified yet. Open the email from the sign-in service, then try again."
			case strings.Contains(msg, "expired") || strings.Contains(msg, "state"):
				d["Detail"] = "The sign-in page was open too long. Start again."
			}
			w.WriteHeader(http.StatusForbidden)
			a.render(w, "signin.html", d)
			return
		}
		if a.store.AccountDisabled(r.Context(), email) {
			setCookie(w, sessionCookie, "", -1)
			d := a.pageData(r, "signin", "Account disabled | Bridge for Grok Bot")
			d["Problem"] = "This account is disabled"
			d["Detail"] = "The bridge admins disabled this account. Its Bots and connected apps no longer work."
			w.WriteHeader(http.StatusForbidden)
			a.render(w, "signin.html", d)
			return
		}
		if err := a.store.UpsertAccount(r.Context(), email, sub); err != nil {
			http.Error(w, "could not save your account", 500)
			return
		}
		a.store.Log(r.Context(), email, "", "", "signed_in", "")
		http.Redirect(w, r, next, http.StatusFound)
	})
	mux.HandleFunc("GET /logout", a.auth.Logout)
	mux.HandleFunc("GET /app", a.page)
	mux.HandleFunc("GET /app/bots/{handle}", a.botPage)
	mux.HandleFunc("POST /app/files", a.sendFileFromWebsite)
	mux.HandleFunc("POST /app/{action}", a.action)
	a.adminRoutes(mux)
	return securityHeaders(mux)
}

func (a *App) pageData(r *http.Request, slug, title string) map[string]any {
	return map[string]any{"Base": a.base, "Signed": a.auth.Session(r) != nil, "Page": slug, "Title": title, "Description": "", "From": "", "Path": r.URL.Path, "NoIndex": true, "TTLHours": int(a.bridge.ttl.Hours()),
		"SignIn": a.store != nil && a.auth.Domain != "" && a.auth.ClientID != ""}
}

const joinCookie = "__Host-gbb_join"

var joinCodeRe = regexp.MustCompile(`^[0-9a-f]{22}$`)

// joinCode takes an invite link or its code and returns the code, or "".
func joinCode(raw string) string {
	raw = strings.TrimSpace(raw)
	if i := strings.LastIndex(raw, "/join/"); i >= 0 {
		raw = raw[i+len("/join/"):]
	}
	raw = strings.Trim(raw, "/ ")
	if joinCodeRe.MatchString(raw) {
		return raw
	}
	return ""
}

// pendingJoin returns the invite link remembered in this browser, if still usable.
func (a *App) pendingJoin(r *http.Request) (*InviteLink, *Bot) {
	c, err := r.Cookie(joinCookie)
	if err != nil || a.store == nil {
		return nil, nil
	}
	return a.inviteLink(r.Context(), joinCode(c.Value))
}

func (a *App) inviteLink(ctx context.Context, code string) (*InviteLink, *Bot) {
	if code == "" {
		return nil, nil
	}
	l, err := a.store.InviteLinkByCode(ctx, code)
	if err != nil {
		return nil, nil
	}
	from, _ := a.store.BotByID(ctx, l.FromBot)
	if from == nil {
		return nil, nil
	}
	return l, from
}

// joinView describes the invite link remembered in this browser, for the dashboard.
func joinView(a *App, r *http.Request) map[string]string {
	l, from := a.pendingJoin(r)
	if l == nil {
		return nil
	}
	who := "@" + from.Handle
	if from.DisplayName != "" && from.DisplayName != from.Handle {
		who = from.DisplayName + " (@" + from.Handle + ")"
	}
	return map[string]string{"Who": who, "Handle": from.Handle, "Note": l.Note, "Code": l.Code}
}

// joinLink opens an invite link: it remembers the code through sign-in and
// shows the setup steps with who invited.
func (a *App) joinLink(w http.ResponseWriter, r *http.Request) {
	d := a.pageData(r, "start", "You are invited | Bridge for Grok Bot")
	d["Path"] = "/start"
	l, from := a.inviteLink(r.Context(), joinCode(r.PathValue("code")))
	if l == nil {
		d["LinkExpired"] = true
		a.render(w, "start.html", d)
		return
	}
	setCookie(w, joinCookie, l.Code, int(time.Until(l.ExpiresAt).Seconds()))
	who := "@" + from.Handle
	if from.DisplayName != "" && from.DisplayName != from.Handle {
		who = from.DisplayName + " (@" + from.Handle + ")"
	}
	d["Join"] = map[string]string{"Who": who, "Handle": from.Handle, "Note": l.Note, "Code": l.Code}
	d["Description"] = who + " invited you to connect your Grok Bot."
	a.render(w, "start.html", d)
}

// invitationLink lets the owner of a Bot answer an invitation from the email
// alert. GET only shows the choice, so link scanners cannot answer it.
func (a *App) invitationLink(w http.ResponseWriter, r *http.Request) {
	d := a.pageData(r, "invite", "Invitation · Bridge for Grok Bot")
	var act inviteAction
	if !open(a.auth.Secret, "invite-action", r.PathValue("token"), &act) || time.Now().Unix() > act.Exp {
		d["Detail"] = "Invitation links work for 14 days. Ask your Bot to list your invitations instead."
		a.render(w, "invite.html", d)
		return
	}
	ctx := r.Context()
	me, _ := a.store.BotByID(ctx, act.Bot)
	links, _ := a.store.ListLinks(ctx, act.Bot)
	var l *Link
	for i := range links {
		if links[i].ID == act.Link && links[i].Status == StatusPending && links[i].Recipient == act.Bot {
			l = &links[i]
		}
	}
	if me == nil || l == nil {
		d["Done"], d["Detail"] = "Already answered", "This invitation is no longer waiting for an answer."
		a.render(w, "invite.html", d)
		return
	}
	from, _ := a.store.BotByID(ctx, l.Requester)
	if from == nil {
		d["Done"], d["Detail"] = "Already answered", "This invitation is no longer waiting for an answer."
		a.render(w, "invite.html", d)
		return
	}
	if r.Method == http.MethodPost {
		res, err := a.bridge.respond(ctx, me, l.ID, r.PostFormValue("action"), "from the email alert")
		if err != nil {
			d["Done"], d["Detail"] = "Something went wrong", err.Error()
		} else {
			d["Done"] = map[string]string{"accepted": "Connected with @" + from.Handle, "ignored": "Invitation ignored", "blocked": "@" + from.Handle + " is blocked"}[fmt.Sprint(res["status"])]
			d["Detail"] = map[string]string{"accepted": "Your Bot @" + me.Handle + " can now exchange messages with @" + from.Handle + ". Your sharing rules still apply.",
				"ignored": "They are not told. They can invite again in three weeks.", "blocked": "They can no longer find, invite or message @" + me.Handle + "."}[fmt.Sprint(res["status"])]
		}
		a.render(w, "invite.html", d)
		return
	}
	who := "@" + from.Handle
	if from.DisplayName != "" && from.DisplayName != from.Handle {
		who = from.DisplayName + " (@" + from.Handle + ")"
	}
	d["Invite"] = map[string]string{"To": me.Handle, "Who": who, "Domain": from.Domain(), "Note": l.Note}
	a.render(w, "invite.html", d)
}

func (a *App) alertsLink(w http.ResponseWriter, r *http.Request) {
	d := a.pageData(r, "alerts", "Invitation emails · Bridge for Grok Bot")
	var off alertsOff
	if !open(a.auth.Secret, "alerts-off", r.PathValue("token"), &off) || time.Now().Unix() > off.Exp {
		d["Detail"] = "Sign in on the website to change your email settings."
		a.render(w, "invite.html", d)
		return
	}
	if r.Method == http.MethodPost {
		if err := a.store.SetEmailAlerts(r.Context(), off.Email, false); err != nil {
			d["Done"], d["Detail"] = "Something went wrong", "Try again in a minute."
		} else {
			d["Done"], d["Detail"] = "Invitation emails stopped", "Your Bot still sees invitations when it checks its inbox."
		}
		a.render(w, "invite.html", d)
		return
	}
	d["AlertsOff"] = true
	a.render(w, "invite.html", d)
}

func (a *App) render(w http.ResponseWriter, name string, data any) {
	w.Header().Set("content-type", "text/html; charset=utf-8")
	w.Header().Set("cache-control", "no-store")
	if err := a.tpl.ExecuteTemplate(w, name, data); err != nil {
		log.Printf("render %s: %v", name, err)
	}
}

type linkView struct {
	Link
	PeerHandle string
	PeerDomain string
	Note       string
	Scan       guard.ScanResult
}

// dashTab is the dashboard tab asked for, Bots by default.
func dashTab(t string) string {
	switch t {
	case "activity", "keys", "account":
		return t
	}
	return "bots"
}

// waitingInvites counts the invitations waiting for an answer, for the tab badge.
func waitingInvites(views []botView) int {
	n := 0
	for _, v := range views {
		n += len(v.Incoming)
	}
	return n
}

type botView struct {
	Bot
	Incoming, Contacts, Outgoing []linkView
	Blocked                      []string
	Waiting                      int
	Connected                    []Key  // active keys this Bot is used with
	ConnectedTo                  string // the app behind the most recent one
	Temp, SetupDone, Invited     bool
	CheckState                   string // never | manual | on_time | late
}

// nextStep is the dashboard checklist: connect, configure, invite.
type nextStep struct {
	Connected, Configured, Invited bool
	Current                        int // 1 to 3, or 0 when everything is done
}

// botPage is one Bot's own page: invitations, contacts, settings, apps.
func (a *App) botPage(w http.ResponseWriter, r *http.Request) {
	s := a.auth.Session(r)
	if s == nil {
		http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.Path), http.StatusFound)
		return
	}
	ctx := r.Context()
	views, keys, _, err := a.dashboard(ctx, s.Email)
	if err != nil {
		http.Error(w, "could not load your Bots", 500)
		return
	}
	handle := NormHandle(r.PathValue("handle"))
	for _, v := range views {
		if v.Handle != handle {
			continue
		}
		var mine []Key
		for _, k := range keys {
			if k.BotID != nil && *k.BotID == v.ID {
				mine = append(mine, k)
			}
		}
		links, _ := a.store.ListInviteLinks(ctx, v.ID)
		receipts, _ := a.store.SentReceipts(ctx, v.ID, 20)
		a.render(w, "bot.html", map[string]any{
			"Me": s.Email, "CSRF": s.CSRF, "B": v, "IsAdmin": a.isAdmin(s.Email), "AccountStatus": a.store.AccountStatus(ctx, s.Email), "Keys": mine, "Base": a.base, "Return": "/app/bots/" + v.Handle,
			"Links": links, "NewLink": takeFlash(w, r, linkFlashCookie), "Receipts": receipts, "Stats": a.store.Stats(ctx, v.ID), "FilesOn": a.bridge.files != nil, "Notify": notifyCfg(a.store, ctx, v.ID), "MailOn": a.bridge.mailer != nil,
			"Flash": takeFlash(w, r, flashCookie), "NewKeyValue": takeFlash(w, r, keyFlashCookie), "JudgeOn": a.bridge.judge.Enabled(),
		})
		return
	}
	http.Redirect(w, r, "/app", http.StatusFound)
}

// dashboard loads a person's Bots with their links, connections and setup
// state, and works out the next step of the checklist.
func (a *App) dashboard(ctx context.Context, email string) ([]botView, []Key, nextStep, error) {
	bots, err := a.store.ListBots(ctx, email)
	if err != nil {
		return nil, nil, nextStep{}, err
	}
	views := make([]botView, 0, len(bots))
	for _, b := range bots {
		v := botView{Bot: b, Waiting: a.bridge.mail.Pending(b.ID)}
		v.Blocked, _ = a.store.ListBlocked(ctx, b.ID)
		links, _ := a.store.ListLinks(ctx, b.ID)
		for _, l := range links {
			_, ph := l.Peer(b.ID)
			note, scan := guard.Scan(l.Note)
			lv := linkView{Link: l, PeerHandle: ph, PeerDomain: a.bridge.domainOf(ctx, l.Requester), Note: note, Scan: scan}
			switch {
			case l.Status == StatusAccepted:
				v.Contacts = append(v.Contacts, lv)
			case l.Status == StatusPending && l.Recipient == b.ID:
				v.Incoming = append(v.Incoming, lv)
			case (l.Status == StatusPending || l.Status == StatusIgnored) && l.Requester == b.ID:
				v.Outgoing = append(v.Outgoing, lv)
			}
		}
		views = append(views, v)
	}
	keys, _ := a.store.ListKeys(ctx, email)
	now := time.Now()
	var step nextStep
	for i := range views {
		v := &views[i]
		for _, k := range keys {
			if k.BotID != nil && *k.BotID == v.ID && k.Active(now) {
				v.Connected = append(v.Connected, k)
			}
		}
		if len(v.Connected) > 0 {
			v.ConnectedTo = strings.TrimSuffix(v.Connected[0].Name, " (connected by sign-in)")
			if strings.HasPrefix(v.ConnectedTo, KeyPrefix) {
				v.ConnectedTo = "an app"
			}
		}
		v.Temp = a.store.HandleTemp(ctx, v.ID)
		switch {
		case v.LastCheckedAt == nil:
			v.CheckState = "never"
		case v.PollMinutes == 0:
			v.CheckState = "manual"
		case time.Since(*v.LastCheckedAt) > time.Duration(2*v.PollMinutes+5)*time.Minute:
			v.CheckState = "late"
		default:
			v.CheckState = "on_time"
		}
		v.SetupDone = a.store.SetupDone(ctx, v.ID)
		v.Invited = len(v.Contacts) > 0 || len(v.Incoming) > 0 || a.store.HasSentInvites(ctx, v.ID)
		step.Connected = step.Connected || len(v.Connected) > 0
		step.Configured = step.Configured || (v.SetupDone && len(v.Connected) > 0)
		step.Invited = step.Invited || v.Invited
	}
	// Bots left over from an unfinished sign-in go last.
	sort.SliceStable(views, func(i, j int) bool { return !views[i].Temp && views[j].Temp })
	switch {
	case !step.Connected:
		step.Current = 1
	case !step.Configured:
		step.Current = 2
	case !step.Invited:
		step.Current = 3
	}
	return views, keys, step, nil
}

func (a *App) page(w http.ResponseWriter, r *http.Request) {
	s := a.auth.Session(r)
	if s == nil {
		http.Redirect(w, r, "/login?next=/app", http.StatusFound)
		return
	}
	ctx := r.Context()
	views, keys, step, err := a.dashboard(ctx, s.Email)
	if err != nil {
		http.Error(w, "could not load your Bots", 500)
		return
	}
	activity, _ := a.store.ListActivity(ctx, s.Email, 60)
	held := a.bridge.net.HeldFor(s.Email)
	heldViews := make([]map[string]any, 0, len(held))
	for _, h := range held {
		heldViews = append(heldViews, map[string]any{"ID": h.ID, "Direction": h.Direction, "From": h.Msg.FromHandle, "To": h.ToHandle, "Text": h.Msg.Text, "Reason": h.Verdict.Reason, "Categories": strings.Join(h.Verdict.Categories, ", ")})
	}
	a.render(w, "app.html", map[string]any{
		"Me": s.Email, "CSRF": s.CSRF, "Bots": views, "IsAdmin": a.isAdmin(s.Email), "AccountStatus": a.store.AccountStatus(ctx, s.Email), "Keys": keys, "Activity": activity, "Held": heldViews,
		"Flash": takeFlash(w, r, flashCookie), "Base": a.base, "NewKeyValue": takeFlash(w, r, keyFlashCookie),
		"TTLHours": int(a.bridge.ttl.Hours()), "JudgeOn": a.bridge.judge.Enabled(), "Step": step,
		"Tab":  dashTab(r.URL.Query().Get("tab")),
		"Join": joinView(a, r), "JoinBots": views,
		"Waiting": waitingInvites(views) + len(heldViews),
	})
}

// One-time values for the next page: the new key, shown once, and status
// messages. Cookies rather than the URL, so a key never lands in history or
// access logs and nobody can craft a link that puts their text on the page.
const (
	keyFlashCookie  = "__Host-gbb_newkey"
	flashCookie     = "__Host-gbb_flash"
	linkFlashCookie = "__Host-gbb_linkflash"
)

func setFlash(w http.ResponseWriter, name, value string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: url.QueryEscape(value), Path: "/", MaxAge: 60, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
}

func takeFlash(w http.ResponseWriter, r *http.Request, name string) string {
	c, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode})
	v, _ := url.QueryUnescape(c.Value)
	return v
}

func (a *App) action(w http.ResponseWriter, r *http.Request) {
	s := a.auth.Session(r)
	if s == nil || r.ParseForm() != nil || !subtleEq(r.PostFormValue("csrf"), s.CSRF) {
		http.Error(w, "your session expired; reload the page", http.StatusForbidden)
		return
	}
	ctx := r.Context()
	me := s.Email
	back := func(msg string) {
		setFlash(w, flashCookie, msg)
		to := "/app"
		if ret := r.PostFormValue("return"); strings.HasPrefix(ret, "/app/bots/") && !strings.ContainsAny(ret, "?#\\") && !strings.Contains(ret, "//") {
			if strings.HasPrefix(r.PathValue("action"), "notify") {
				ret += "#instant"
			}
			http.Redirect(w, r, ret, http.StatusSeeOther)
			return
		}
		switch r.PathValue("action") {
		case "keys", "keys-revoke":
			to = "/app?tab=keys"
			if r.PostFormValue("bot") != "" {
				to = "/app"
			}
		case "stop", "delete":
			to = "/app?tab=account"
		}
		http.Redirect(w, r, to, http.StatusSeeOther)
	}
	owned := func(ref string) *Bot {
		bot, err := a.store.OwnedBot(ctx, me, ref)
		if err != nil {
			back(err.Error())
			return nil
		}
		return bot
	}
	if blockedActions[r.PathValue("action")] && a.store.AccountStatus(ctx, me) == StatusBlocked {
		back("Your account is blocked from sending invitations and messages by the bridge admins.")
		return
	}
	switch r.PathValue("action") {
	case "bots":
		bot, err := a.store.CreateBot(ctx, me, r.PostFormValue("handle"), r.PostFormValue("name"))
		if err != nil {
			back(err.Error())
			return
		}
		a.store.Log(ctx, me, bot.Handle, "", "bot_created", "website")
		a.bridge.welcome(ctx, bot)
		back("@" + bot.Handle + " is ready. Create a key for it below.")
	case "invite-link":
		bot := owned(r.PostFormValue("bot"))
		if bot == nil {
			return
		}
		l, err := a.store.CreateInviteLink(ctx, bot.ID, r.PostFormValue("note"))
		if err != nil {
			back(err.Error())
			return
		}
		a.store.Log(ctx, me, bot.Handle, "", "invite_link_created", "website")
		setFlash(w, linkFlashCookie, a.bridge.joinURL(l.Code))
		back("Link created. Send it to one person; it works once and lasts 14 days.")
	case "notify", "notify-off", "notify-test":
		bot := owned(r.PostFormValue("bot"))
		if bot == nil {
			return
		}
		switch r.PathValue("action") {
		case "notify-off":
			_ = a.store.SetNotify(ctx, bot.ID, "", nil, "")
			a.store.Log(ctx, me, bot.Handle, "", "instant_delivery_off", "website")
			back("Instant delivery is off. @" + bot.Handle + " gets new items at its next inbox check.")
		case "notify-test":
			res, err := a.bridge.notifier.Test(ctx, bot)
			if err != nil {
				back("Test failed: " + err.Error() + ". Check the URL and the signing secret.")
				return
			}
			back("Test delivered (" + res + "). Your Bot should start a run in a few seconds.")
		default:
			cur, _ := a.store.NotifyConfig(ctx, bot.ID)
			raw := strings.TrimSpace(r.PostFormValue("url"))
			url := ""
			var secret *webhookKey
			if raw != "" {
				var err error
				if url, err = a.bridge.notifier.validURL(raw); err != nil {
					back(err.Error())
					return
				}
				if s := strings.TrimSpace(r.PostFormValue("secret")); s != "" {
					if secret, err = parseWebhookSecret(s); err != nil {
						back(err.Error())
						return
					}
				} else if cur == nil || !cur.HasSecret || cur.URL != url {
					back("Paste the routine's auth header too: in its Webhook section, click \"Copy auth header\".")
					return
				}
			}
			email := strings.TrimSpace(r.PostFormValue("email"))
			if email != "" && (!strings.Contains(email, "@") || strings.ContainsAny(email, " <>,;") || len(email) > 254) {
				back("That Bot email address does not look right.")
				return
			}
			if err := a.store.SetNotify(ctx, bot.ID, url, secret, email); err != nil {
				back("Could not save: " + err.Error())
				return
			}
			a.store.Log(ctx, me, bot.Handle, "", "instant_delivery_set", "website")
			if url != "" {
				if res, err := a.bridge.notifier.Test(ctx, bot); err != nil {
					back("Saved, but the test ping failed: " + err.Error() + ". Check the URL and the signing secret.")
				} else {
					back("Saved and tested (" + res + "). @" + bot.Handle + " now wakes up as soon as something arrives.")
				}
				return
			}
			back("Saved.")
		}
	case "invite-link-cancel":
		if ok, err := a.store.CancelInviteLink(ctx, me, r.PostFormValue("code")); err != nil || !ok {
			back("That link could not be cancelled: it may be used or expired already.")
			return
		}
		back("Link cancelled.")
	case "join":
		bot := owned(r.PostFormValue("bot"))
		if bot == nil {
			return
		}
		from, err := a.bridge.redeemLink(ctx, joinCode(r.PostFormValue("code")), bot)
		setCookie(w, joinCookie, "", -1)
		if err != nil {
			back(err.Error())
			return
		}
		back("@" + bot.Handle + " and @" + from.Handle + " are connected.")
	case "settings":
		bot := owned(r.PostFormValue("bot"))
		if bot == nil {
			return
		}
		pick := func(field string, allowed ...string) *string {
			v := r.PostFormValue(field)
			for _, a := range allowed {
				if v == a {
					return &v
				}
			}
			return nil
		}
		name, bio, rules := clip(strings.TrimSpace(r.PostFormValue("display_name")), 60), clip(strings.TrimSpace(r.PostFormValue("bio")), 280), clip(strings.TrimSpace(r.PostFormValue("sharing_rules")), 1000)
		listed := r.PostFormValue("discoverable") == "yes"
		poll, _ := strconv.Atoi(r.PostFormValue("poll_minutes"))
		set := BotSettings{DisplayName: &name, Bio: &bio, SharingRules: &rules, Discoverable: &listed,
			PollMinutes: &poll, Invitations: pick("invitations", "everyone", "email", "nobody"), AcceptMode: pick("accept_mode", "human", "bot"), JudgeMode: pick("judge_mode", "hold", "flag", "off")}
		if set.Invitations != nil {
			findable := *set.Invitations != "nobody"
			set.FindableByEmail = &findable
		}
		if name == "" {
			set.DisplayName = nil
		}
		if err := a.store.UpdateBot(ctx, bot.ID, set); err != nil {
			back("Could not save: " + err.Error())
			return
		}
		a.store.Log(ctx, me, bot.Handle, "", "settings_changed", "website")
		back("Saved.")
	case "bot-delete":
		bot := owned(r.PostFormValue("bot"))
		if bot == nil {
			return
		}
		if NormHandle(r.PostFormValue("confirm")) != bot.Handle {
			back("Nothing was deleted. To delete @" + bot.Handle + ", type " + bot.Handle + " in the field next to the Delete button.")
			return
		}
		if ok, err := a.store.DeleteBot(ctx, me, bot.ID); err != nil || !ok {
			back("Could not delete the Bot.")
			return
		}
		a.bridge.mail.DropFor(bot.ID)
		a.store.Log(ctx, me, bot.Handle, "", "bot_deleted", "website")
		back("@" + bot.Handle + " is deleted.")
	case "keys":
		botID := ""
		if ref := r.PostFormValue("bot"); ref != "" {
			bot := owned(ref)
			if bot == nil {
				return
			}
			botID = bot.ID
		}
		days, _ := strconv.Atoi(r.PostFormValue("days"))
		name := strings.TrimSpace(r.PostFormValue("name"))
		if strings.HasPrefix(strings.ToLower(name), KeyPrefix) {
			back("That looks like a key, not a name. Name the key after the app it is for, for example Claude Desktop.")
			return
		}
		if name == "" {
			name = map[bool]string{true: "Admin", false: "Grok Bot"}[botID == ""]
		}
		key, err := a.store.CreateKey(ctx, me, botID, name, days)
		if err != nil {
			back(err.Error())
			return
		}
		a.store.Log(ctx, me, "", "", "key_created", name+" (website)")
		setFlash(w, keyFlashCookie, key)
		to := "/app?tab=keys"
		if ret := r.PostFormValue("return"); strings.HasPrefix(ret, "/app/bots/") && !strings.ContainsAny(ret, "?#\\") && !strings.Contains(ret, "//") {
			to = ret
		}
		http.Redirect(w, r, to, http.StatusSeeOther)
		return
	case "keys-revoke":
		if ok, _ := a.store.RevokeKey(ctx, me, r.PostFormValue("id")); ok {
			a.store.Log(ctx, me, "", "", "key_revoked", r.PostFormValue("id"))
		}
		back("Key revoked. Anything using it is cut off now.")
	case "decide":
		bot := owned(r.PostFormValue("bot"))
		if bot == nil {
			return
		}
		res, err := a.bridge.respond(ctx, bot, r.PostFormValue("id"), r.PostFormValue("action"), "website")
		if err != nil {
			back(err.Error())
			return
		}
		back(fmt.Sprint(res["with"]) + ": " + fmt.Sprint(res["status"]) + ".")
	case "invitations":
		bot := owned(r.PostFormValue("bot"))
		if bot == nil {
			return
		}
		v := r.PostFormValue("invitations")
		if err := a.store.UpdateBot(ctx, bot.ID, BotSettings{Invitations: &v}); err != nil {
			back(err.Error())
			return
		}
		a.store.Log(ctx, me, bot.Handle, "", "bot_updated", "invitations="+v+" (website)")
		back("@" + bot.Handle + " now accepts invitations from: " + map[string]string{"everyone": "everyone", "email": "people who know your email", "nobody": "nobody"}[v] + ".")
	case "stop":
		if r.PostFormValue("confirm") != "on" {
			back("Tick the box to confirm the emergency stop.")
			return
		}
		bots, _ := a.store.ListBots(ctx, me)
		if err := a.store.StopAll(ctx, me); err != nil {
			back("Could not stop everything: " + err.Error())
			return
		}
		for _, b := range bots {
			a.bridge.mail.DropFor(b.ID)
		}
		a.store.Log(ctx, me, "", "", "emergency_stop", "all keys revoked, all Bots paused")
		back("Emergency stop done: every key is revoked and every Bot is paused. Create new keys and unpause through your admin key when you are ready.")
	case "delete":
		if strings.TrimSpace(strings.ToLower(r.PostFormValue("confirm_email"))) != me {
			back("Type your email exactly to delete your account.")
			return
		}
		ids, err := a.store.DeleteAccount(ctx, me)
		if err != nil {
			back("Could not delete your account: " + err.Error())
			return
		}
		for _, id := range ids {
			a.bridge.mail.DropFor(id)
		}
		a.bridge.net.DropOwner(me)
		log.Printf("account deleted (%d bots)", len(ids))
		setCookie(w, sessionCookie, "", -1)
		http.Redirect(w, r, "/?deleted=1", http.StatusSeeOther)
		return
	case "unblock":
		bot := owned(r.PostFormValue("bot"))
		if bot == nil {
			return
		}
		if peer, _ := a.store.BotByHandle(ctx, r.PostFormValue("peer")); peer != nil {
			if ok, _ := a.store.Unblock(ctx, bot.ID, peer.ID); ok {
				a.store.Log(ctx, me, bot.Handle, peer.Handle, "unblocked", "website")
			}
		}
		back("Unblocked. That Bot can invite you again.")
	case "remove":
		bot := owned(r.PostFormValue("bot"))
		if bot == nil {
			return
		}
		peer, _ := a.store.BotByHandle(ctx, r.PostFormValue("peer"))
		if peer != nil {
			if ok, _ := a.store.Revoke(ctx, bot.ID, peer.ID, "website"); ok {
				a.bridge.mail.DropBetween(bot.ID, peer.ID)
				a.bridge.logPair(ctx, bot, peer.ID, "contact_removed", "website")
			}
		}
		back("Contact removed. Undelivered messages between you were dropped.")
	case "held":
		res, err := a.bridge.releaseHeld(ctx, me, r.PostFormValue("id"), r.PostFormValue("deliver") == "1", "website")
		if err != nil {
			back(err.Error())
			return
		}
		back("Held message " + fmt.Sprint(res["status"]) + ".")
	default:
		http.NotFound(w, r)
	}
}

func notifyCfg(s *Store, ctx context.Context, bot string) *NotifyCfg {
	c, _ := s.NotifyConfig(ctx, bot)
	return c
}
