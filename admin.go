package main

import (
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
)

// The admin back office: every account on the platform with its activity,
// and the power to block, disable or delete it. Only for the emails in
// ADMIN_EMAILS. It shows metadata and counts, never message text: the bridge
// does not store any.

// blockedActions reach other people from the website. Blocked accounts
// cannot use them.
var blockedActions = map[string]bool{"invite-link": true, "invitations": true, "join": true}

var adminActionNames = map[string]string{
	"status_blocked": "Blocked from sending", "status_disabled": "Disabled", "status_active": "Restored",
	"keys_revoked": "Revoked all keys", "bot_paused": "Paused a Bot", "bot_resumed": "Resumed a Bot", "deleted": "Deleted the account",
}

func parseAdmins(list string) map[string]bool {
	m := map[string]bool{}
	for _, e := range strings.Split(list, ",") {
		if e = strings.ToLower(strings.TrimSpace(e)); strings.Contains(e, "@") {
			m[e] = true
		}
	}
	return m
}

func (a *App) isAdmin(email string) bool { return email != "" && a.admins[strings.ToLower(email)] }

// adminSession returns the signed-in admin. Anyone else gets a 404, so the
// back office does not reveal that it exists.
func (a *App) adminSession(w http.ResponseWriter, r *http.Request) *session {
	s := a.auth.Session(r)
	if s == nil {
		http.Redirect(w, r, "/login?next="+url.QueryEscape(r.URL.RequestURI()), http.StatusFound)
		return nil
	}
	if !a.isAdmin(s.Email) {
		log.Printf("admin page refused to a signed-in non-admin (%s %s)", r.Method, r.URL.Path)
		http.NotFound(w, r)
		return nil
	}
	w.Header().Set("x-robots-tag", "noindex, nofollow")
	return s
}

func (a *App) adminRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin", a.adminHome)
	mux.HandleFunc("GET /admin/users/{email}", a.adminUser)
	mux.HandleFunc("POST /admin/{action}", a.adminAction)
}

func (a *App) adminHome(w http.ResponseWriter, r *http.Request) {
	s := a.adminSession(w, r)
	if s == nil {
		return
	}
	ctx := r.Context()
	q := r.URL.Query()
	status, sort := q.Get("status"), q.Get("sort")
	switch status {
	case StatusActive, StatusBlocked, StatusDisabled:
	default:
		status = ""
	}
	if _, ok := adminSorts[sort]; !ok {
		sort = "active"
	}
	ov, err := a.store.Overview(ctx)
	if err != nil {
		log.Printf("admin overview: %v", err)
	}
	users, err := a.store.AdminUsers(ctx, q.Get("q"), status, sort, 200)
	if err != nil {
		log.Printf("admin users: %v", err)
	}
	actions, _ := a.store.AdminLog(ctx, "", 30)
	a.render(w, "admin.html", map[string]any{
		"Me": s.Email, "CSRF": s.CSRF, "IsAdmin": true, "Title": "Admin", "Flash": takeFlash(w, r, flashCookie),
		"O": ov, "Users": users, "Q": q.Get("q"), "Status": status, "Sort": sort, "Actions": actions,
		"Waiting": a.bridge.mail.PendingAll(), "Admins": len(a.admins), "FilesWaiting": a.filesWaiting(),
	})
}

func (a *App) adminUser(w http.ResponseWriter, r *http.Request) {
	s := a.adminSession(w, r)
	if s == nil {
		return
	}
	ctx := r.Context()
	email := strings.ToLower(r.PathValue("email"))
	u, err := a.store.AdminUser(ctx, email)
	if err != nil || u == nil {
		setFlash(w, flashCookie, "No account with that email.")
		http.Redirect(w, r, "/admin", http.StatusSeeOther)
		return
	}
	bots, _ := a.store.AdminBots(ctx, email)
	keys, _ := a.store.ListKeys(ctx, email)
	activity, _ := a.store.ListActivity(ctx, email, 80)
	actions, _ := a.store.AdminLog(ctx, email, 30)
	a.render(w, "admin_user.html", map[string]any{
		"Me": s.Email, "CSRF": s.CSRF, "IsAdmin": true, "Title": u.Email + " · Admin", "Flash": takeFlash(w, r, flashCookie),
		"U": u, "Bots": bots, "Keys": keys, "Activity": activity, "Actions": actions,
		"Self": email == strings.ToLower(s.Email), "TargetAdmin": a.isAdmin(email),
	})
}

func (a *App) adminAction(w http.ResponseWriter, r *http.Request) {
	s := a.auth.Session(r)
	if s == nil || !a.isAdmin(s.Email) {
		if s != nil {
			log.Printf("admin action refused to a signed-in non-admin (%s)", r.URL.Path)
		}
		http.NotFound(w, r)
		return
	}
	if r.ParseForm() != nil || !subtleEq(r.PostFormValue("csrf"), s.CSRF) {
		http.Error(w, "your session expired; reload the page", http.StatusForbidden)
		return
	}
	ctx := r.Context()
	admin := s.Email
	email := strings.ToLower(strings.TrimSpace(r.PostFormValue("email")))
	reason := r.PostFormValue("reason")
	back := func(msg string) {
		setFlash(w, flashCookie, msg)
		to := "/admin"
		if email != "" && r.PathValue("action") != "delete" {
			to = "/admin/users/" + url.PathEscape(email)
		}
		http.Redirect(w, r, to, http.StatusSeeOther)
	}
	if email == "" {
		back("Pick an account.")
		return
	}
	// Admins cannot lock themselves or another admin out: remove them from
	// ADMIN_EMAILS first.
	if act := r.PathValue("action"); act != "bot-pause" && act != "bot-resume" && a.isAdmin(email) {
		back("That account is a platform admin. Remove it from ADMIN_EMAILS first.")
		return
	}
	switch r.PathValue("action") {
	case "block", "disable", "restore":
		status := map[string]string{"block": StatusBlocked, "disable": StatusDisabled, "restore": StatusActive}[r.PathValue("action")]
		if err := a.store.SetAccountStatus(ctx, admin, email, status, reason); err != nil {
			back("Could not change the account: " + err.Error())
			return
		}
		a.store.Log(ctx, email, "", "", "account_"+status, "by the bridge admins")
		log.Printf("admin %s set %s to %s", admin, email, status)
		back(map[string]string{
			StatusBlocked:  email + " is blocked: their Bots can read but cannot send messages or invitations.",
			StatusDisabled: email + " is disabled: sign-in, keys and connected apps are refused, and their Bots are unreachable.",
			StatusActive:   email + " is active again.",
		}[status])
	case "revoke-keys":
		n, err := a.store.RevokeAllKeys(ctx, email)
		if err != nil {
			back("Could not revoke the keys: " + err.Error())
			return
		}
		a.store.AdminLogAdd(ctx, admin, email, "keys_revoked", fmt.Sprint(n))
		a.store.Log(ctx, email, "", "", "keys_revoked", "by the bridge admins")
		back(fmt.Sprintf("%d key%s and connected app%s revoked. The person can connect again unless the account is disabled.", n, plural(n), plural(n)))
	case "bot-pause", "bot-resume":
		pause := r.PathValue("action") == "bot-pause"
		bot, err := a.store.SetBotPaused(ctx, r.PostFormValue("bot"), pause)
		if err != nil {
			back(err.Error())
			return
		}
		verb := map[bool]string{true: "paused", false: "resumed"}[pause]
		a.store.AdminLogAdd(ctx, admin, email, "bot_"+verb, "@"+bot.Handle)
		a.store.Log(ctx, email, bot.Handle, "", "bot_"+verb, "by the bridge admins")
		back("@" + bot.Handle + " " + verb + ".")
	case "delete":
		if strings.ToLower(strings.TrimSpace(r.PostFormValue("confirm"))) != email {
			email0 := email
			setFlash(w, flashCookie, "Type the account's email exactly to delete it.")
			http.Redirect(w, r, "/admin/users/"+url.PathEscape(email0), http.StatusSeeOther)
			return
		}
		ids, err := a.store.DeleteAccount(ctx, email)
		if err != nil {
			back("Could not delete the account: " + err.Error())
			return
		}
		for _, id := range ids {
			a.bridge.mail.DropFor(id)
		}
		a.bridge.net.DropOwner(email)
		a.store.AdminLogAdd(ctx, admin, email, "deleted", strings.TrimSpace(reason))
		log.Printf("admin %s deleted an account (%d bots)", admin, len(ids))
		back(email + " and its " + fmt.Sprint(len(ids)) + " Bot(s) are deleted.")
	default:
		http.NotFound(w, r)
	}
}

func (a *App) filesWaiting() int {
	if a.bridge.files == nil {
		return 0
	}
	return a.bridge.files.Count()
}

func plural[T int | int64](n T) string {
	if n == 1 {
		return ""
	}
	return "s"
}
