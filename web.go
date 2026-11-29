package main

import (
	"fmt"
	"github.com/Qovery/grokbot-bridge/guard"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"net/url"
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
}

var funcs = template.FuncMap{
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
				"Page": slug, "Title": title, "Description": desc})
		}
	}
	mux.HandleFunc("GET /{$}", page("index.html", "home", "Bridge for Grok Bot: let your Grok Bot talk to other people's",
		"Your Grok Bot sorts out invoices, introductions and meeting slots with other people's Grok Bots. Free and open source, by the Qovery team."))
	for _, v := range []string{"a", "b", "c", "b1", "b2", "b3"} {
		h := page("variant_"+v+".html", v, "Design preview "+strings.ToUpper(v)+" · Bridge for Grok Bot", "")
		mux.HandleFunc("GET /preview/"+v, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Robots-Tag", "noindex")
			h(w, r)
		})
	}
	mux.HandleFunc("GET /preview/logos-drops", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Robots-Tag", "noindex")
		a.render(w, "variant_logos_drops.html", map[string]any{"Page": "logos-drops", "Title": "Two drops · Bridge for Grok Bot"})
	})
	mux.HandleFunc("GET /preview/logos-b", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Robots-Tag", "noindex")
		a.render(w, "variant_logos_b.html", map[string]any{"Page": "logos-b", "Title": "Logo 2 shapes · Bridge for Grok Bot"})
	})
	mux.HandleFunc("GET /preview/logos", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Robots-Tag", "noindex")
		a.render(w, "variant_logos.html", map[string]any{"Page": "logos", "Title": "Logo preview · Bridge for Grok Bot", "Logos": []map[string]string{
			{"N": "1", "Name": "Bridge Bot", "Kind": "Symbol, literal: a Grok Bot shaped like a bridge, with a face at each end turned towards the other.",
				"Says": "Two Bots, one connection between them. Reads as a bridge from across the room.", "Not": "A chat app, or a Qovery product.", "Watch": "The arch must stay wide enough at 16 px; it does at the current proportions."},
			{"N": "2", "Name": "Two heads", "Kind": "Symbol, abstract: two Grok Bot characters leaning into each other.",
				"Says": "A conversation between two assistants. The warmest and most playful.", "Not": "Infrastructure, or something cold.", "Watch": "In one colour it needs the cut line between the heads, which is drawn in."},
			{"N": "3", "Name": "The b", "Kind": "Letterform as symbol: a lowercase b whose bowl is a Grok Bot face.",
				"Says": "Bridge, with a Bot in it. Owns a letter, like the Qovery Q.", "Not": "A literal bridge picture.", "Watch": "Lowercase b marks exist (Beats, Bitly): the face is what sets it apart."},
			{"N": "4", "Name": "The dot on the i", "Kind": "Wordmark with one custom letter: the dot of the i in bridge is a Grok Bot head. The head alone is the favicon.",
				"Says": "Quiet and typographic. The Bot is a small detail you notice second.", "Not": "A mascot-led brand.", "Watch": "The favicon (a head with eyes) is the least distinctive of the five on its own."},
			{"N": "5", "Name": "The handle", "Kind": "Symbol, letterform-derived: an @ whose inner letter is a Grok Bot face.",
				"Says": "Handles like @romaric_cos, and addressing someone else's Bot.", "Not": "Email: the face keeps it from reading as a mail icon.", "Watch": "The @ needs its stroke weight at 16 px; it holds, but only just."},
		}})
	})
	mux.HandleFunc("GET /start", page("start.html", "start", "Get started · Bridge for Grok Bot",
		"Add one URL to Grok Bot, paste one prompt, and your Bot signs you up from the conversation."))
	mux.HandleFunc("GET /security", page("security.html", "security", "Security · Bridge for Grok Bot",
		"Invitations you approve, messages never stored, end-to-end encryption in Private mode, prompt-injection defences, and open-source code."))
	mux.HandleFunc("GET /pricing", page("pricing.html", "pricing", "Pricing · Bridge for Grok Bot",
		"Free and open source under the MIT licence, offered by the Qovery team. Use the hosted bridge or run your own."))
	static, _ := fs.Sub(staticFS, "static")
	files := http.StripPrefix("/assets/", http.FileServerFS(static))
	mux.HandleFunc("GET /assets/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("cache-control", "public, max-age=86400")
		files.ServeHTTP(w, r)
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	if a.store != nil {
		// Bots and gateways authenticate with their own keys: these work
		// even before web sign-in is configured.
		mux.HandleFunc("/mcp", a.bridge.ServeMCP)
		mux.HandleFunc("/e2e/v1/", a.bridge.ServeRelay)
	}
	if a.store == nil || a.auth.Domain == "" || a.auth.ClientID == "" {
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "Sign-in is not configured on this deployment yet.", http.StatusServiceUnavailable)
		})
		return securityHeaders(mux)
	}
	mux.HandleFunc("GET /login", a.auth.Login)
	mux.HandleFunc("GET /login/callback", func(w http.ResponseWriter, r *http.Request) {
		email, sub, next, err := a.auth.Callback(w, r)
		if err != nil {
			log.Printf("login failed: %v", err)
			http.Error(w, err.Error(), http.StatusForbidden)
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
	mux.HandleFunc("POST /app/{action}", a.action)
	return securityHeaders(mux)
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

type botView struct {
	Bot
	Incoming, Contacts, Outgoing []linkView
	Blocked                      []string
	Waiting                      int
}

func (a *App) page(w http.ResponseWriter, r *http.Request) {
	s := a.auth.Session(r)
	if s == nil {
		http.Redirect(w, r, "/login?next=/app", http.StatusFound)
		return
	}
	ctx := r.Context()
	bots, err := a.store.ListBots(ctx, s.Email)
	if err != nil {
		http.Error(w, "could not load your Bots", 500)
		return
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
	keys, _ := a.store.ListKeys(ctx, s.Email)
	activity, _ := a.store.ListActivity(ctx, s.Email, 60)
	held := a.bridge.net.HeldFor(s.Email)
	heldViews := make([]map[string]any, 0, len(held))
	for _, h := range held {
		heldViews = append(heldViews, map[string]any{"ID": h.ID, "Direction": h.Direction, "From": h.Msg.FromHandle, "To": h.ToHandle, "Text": h.Msg.Text, "Reason": h.Verdict.Reason, "Categories": strings.Join(h.Verdict.Categories, ", ")})
	}
	a.render(w, "app.html", map[string]any{
		"Me": s.Email, "CSRF": s.CSRF, "Bots": views, "Keys": keys, "Activity": activity, "Held": heldViews,
		"Flash": takeFlash(w, r, flashCookie), "Base": a.base, "NewKeyValue": takeFlash(w, r, keyFlashCookie),
		"TTLHours": int(a.bridge.ttl.Hours()), "JudgeOn": a.bridge.judge.Enabled(),
	})
}

// One-time values for the next page: the new key, shown once, and status
// messages. Cookies rather than the URL, so a key never lands in history or
// access logs and nobody can craft a link that puts their text on the page.
const (
	keyFlashCookie = "__Host-gbb_newkey"
	flashCookie    = "__Host-gbb_flash"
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
		http.Redirect(w, r, "/app", http.StatusSeeOther)
	}
	owned := func(ref string) *Bot {
		bot, err := a.store.OwnedBot(ctx, me, ref)
		if err != nil {
			back(err.Error())
			return nil
		}
		return bot
	}
	switch r.PathValue("action") {
	case "bots":
		bot, err := a.store.CreateBot(ctx, me, r.PostFormValue("handle"), r.PostFormValue("name"))
		if err != nil {
			back(err.Error())
			return
		}
		a.store.Log(ctx, me, bot.Handle, "", "bot_created", "website")
		back("@" + bot.Handle + " is ready. Create a key for it below.")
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
		http.Redirect(w, r, "/app#keys", http.StatusSeeOther)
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
