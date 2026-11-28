package main

import (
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
	"active": func(k BotKey) bool { return k.Active(time.Now()) },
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
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		a.render(w, "index.html", map[string]any{"Base": a.base, "Signed": a.auth.Session(r) != nil, "TTLHours": int(a.bridge.ttl.Hours())})
	})
	static, _ := fs.Sub(staticFS, "static")
	files := http.StripPrefix("/assets/", http.FileServerFS(static))
	mux.HandleFunc("GET /assets/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("cache-control", "public, max-age=86400")
		files.ServeHTTP(w, r)
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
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
		if err := a.store.UpsertUser(r.Context(), email, sub); err != nil {
			http.Error(w, "could not save your account", 500)
			return
		}
		a.store.Log(r.Context(), email, "", "signed_in", "")
		http.Redirect(w, r, next, http.StatusFound)
	})
	mux.HandleFunc("GET /logout", a.auth.Logout)
	mux.HandleFunc("GET /app", a.page)
	mux.HandleFunc("POST /app/{action}", a.action)
	mux.HandleFunc("/mcp", a.bridge.ServeMCP)
	return securityHeaders(mux)
}

func (a *App) render(w http.ResponseWriter, name string, data any) {
	w.Header().Set("content-type", "text/html; charset=utf-8")
	w.Header().Set("cache-control", "no-store")
	if err := a.tpl.ExecuteTemplate(w, name, data); err != nil {
		log.Printf("render %s: %v", name, err)
	}
}

type grantView struct {
	Grant
	Peer string
	Note string
	Scan ScanResult
}

func (a *App) page(w http.ResponseWriter, r *http.Request) {
	s := a.auth.Session(r)
	if s == nil {
		http.Redirect(w, r, "/login?next=/app", http.StatusFound)
		return
	}
	ctx := r.Context()
	user, err := a.store.GetUser(ctx, s.Email)
	if err != nil || user == nil {
		http.Redirect(w, r, "/login?next=/app", http.StatusFound)
		return
	}
	keys, _ := a.store.ListKeys(ctx, s.Email)
	grants, _ := a.store.ListGrants(ctx, s.Email)
	activity, _ := a.store.ListActivity(ctx, s.Email)
	var contacts, incoming, outgoing, past []grantView
	for _, g := range grants {
		note, scan := Scan(g.Note)
		v := grantView{Grant: g, Peer: g.Peer(s.Email), Note: note, Scan: scan}
		switch {
		case g.Status == StatusAccepted:
			contacts = append(contacts, v)
		case g.Status == StatusPending && g.Recipient == s.Email:
			incoming = append(incoming, v)
		case g.Status == StatusPending:
			outgoing = append(outgoing, v)
		default:
			past = append(past, v)
		}
	}
	a.render(w, "app.html", map[string]any{
		"Me": s.Email, "CSRF": s.CSRF, "User": user, "Keys": keys, "Contacts": contacts, "Incoming": incoming,
		"Outgoing": outgoing, "Past": past, "Activity": activity, "Waiting": a.bridge.mail.Pending(s.Email),
		"Flash": takeFlash(w, r, flashCookie), "Base": a.base,
		"NewKeyValue": takeFlash(w, r, keyFlashCookie), "TTLHours": int(a.bridge.ttl.Hours()),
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
	switch r.PathValue("action") {
	case "keys":
		name := strings.TrimSpace(r.PostFormValue("name"))
		if name == "" || len(name) > 60 {
			back("Give the key a name of up to 60 characters.")
			return
		}
		days, _ := strconv.Atoi(r.PostFormValue("days"))
		if days != 7 && days != 30 && days != 90 {
			days = 30
		}
		if n, _ := a.store.CountActiveKeys(ctx, me); n >= 5 {
			back("You already have 5 active keys. Revoke one first.")
			return
		}
		key, err := a.store.CreateKey(ctx, me, name, days)
		if err != nil {
			back("Could not create the key.")
			return
		}
		a.store.Log(ctx, me, "", "key_created", name)
		setFlash(w, keyFlashCookie, key)
		http.Redirect(w, r, "/app#keys", http.StatusSeeOther)
		return
	case "keys-revoke":
		if ok, _ := a.store.RevokeKey(ctx, me, r.PostFormValue("id")); ok {
			a.store.Log(ctx, me, "", "key_revoked", r.PostFormValue("id"))
		}
		back("Key revoked. Any bot using it is cut off now.")
	case "request":
		if _, err := a.bridge.requestAccess(ctx, me, r.PostFormValue("email"), r.PostFormValue("note"), "website"); err != nil {
			back(err.Error())
			return
		}
		back("Request sent. They will see it on the bridge and through their bot.")
	case "decide":
		accept := r.PostFormValue("accept") == "1"
		g, err := a.store.Decide(ctx, me, r.PostFormValue("id"), accept, "website")
		if err != nil {
			back(err.Error())
			return
		}
		a.store.Log(ctx, me, g.Requester, "access_"+g.Status, "via website")
		back("Done: " + g.Status + ".")
	case "revoke":
		peer := normEmail(r.PostFormValue("email"))
		if ok, _ := a.store.Revoke(ctx, me, peer); ok {
			a.bridge.mail.DropBetween(me, peer)
			a.store.Log(ctx, me, peer, "access_revoked", "via website")
		}
		back("Connection cut. Undelivered messages between you were dropped.")
	case "settings":
		botCan := r.PostFormValue("bot_can_decide") == "on"
		paused := r.PostFormValue("paused") == "on"
		if err := a.store.SetSettings(ctx, me, botCan, paused); err != nil {
			back("Could not save.")
			return
		}
		if paused {
			a.bridge.mail.DropFor(me)
		}
		a.store.Log(ctx, me, "", "settings_changed", "bot_can_accept="+strconv.FormatBool(botCan)+" paused="+strconv.FormatBool(paused))
		back("Settings saved.")
	default:
		http.NotFound(w, r)
	}
}
