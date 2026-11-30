package main

import (
	"context"
	"embed"
	"github.com/Qovery/grokbot-bridge/guard"
	"html/template"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed static
var staticFS embed.FS

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	base := strings.TrimRight(env("PUBLIC_BASE_URL", "http://localhost:8080"), "/")
	secret := env("SESSION_SECRET", "")
	if len(secret) < 32 {
		log.Fatal("SESSION_SECRET must be at least 32 characters")
	}
	var domains []string
	for _, d := range strings.Split(env("ALLOWED_EMAIL_DOMAINS", ""), ",") {
		if d = strings.ToLower(strings.TrimSpace(d)); d != "" {
			domains = append(domains, d)
		}
	}
	ttlMin, _ := strconv.Atoi(env("MESSAGE_TTL_MINUTES", "1440"))
	auth := &AuthConfig{
		Domain: env("AUTH0_DOMAIN", ""), ClientID: env("AUTH0_CLIENT_ID", ""), ClientSecret: env("AUTH0_CLIENT_SECRET", ""), Audience: env("AUTH0_AUDIENCE", ""),
		BaseURL: base, Secret: []byte(secret), AllowedDomains: domains,
	}

	var store *Store
	if dsn := env("DATABASE_URL", ""); dsn != "" {
		var err error
		for i := 0; i < 10; i++ {
			if store, err = OpenStore(ctx, dsn); err == nil {
				break
			}
			log.Printf("database not ready: %v", err)
			time.Sleep(3 * time.Second)
		}
		if err != nil {
			log.Fatal(err)
		}
		store.SetPepper([]byte(secret))
		auth.Disabled = store.AccountDisabled
		go func() {
			for range time.Tick(time.Hour) {
				store.Prune(context.Background())
			}
		}()
	} else {
		log.Print("DATABASE_URL is not set: serving the public page only")
	}

	tpl := template.Must(template.New("").Funcs(funcs).ParseFS(templateFS, "templates/*.html"))
	ttl := time.Duration(ttlMin) * time.Minute
	app := &App{
		auth: auth, store: store, tpl: tpl, base: base, admins: parseAdmins(env("ADMIN_EMAILS", "")),
		bridge: &Bridge{auth: auth, base: base, onboard: NewOnboarding(), store: store, mail: NewMailbox(ttl, 200, 120), net: NewNetwork(ttl), ttl: ttl, allowedDomains: domains,
			judge:  guard.NewJudge(env("ANTHROPIC_API_KEY", ""), env("JUDGE_MODEL", "claude-opus-5-5")),
			mailer: NewMailer(env("BREVO_API_KEY", ""), env("MAIL_FROM", ""), env("MAIL_FROM_NAME", "Bridge for Grok Bot"))},
	}
	go app.bridge.RecordReceipts()
	app.bridge.startNotifier()
	if bucket := env("FILES_BUCKET", ""); bucket != "" && store != nil {
		app.bridge.files = NewFiles(&S3{Bucket: bucket, Region: env("FILES_REGION", "us-east-1"), Endpoint: env("FILES_ENDPOINT", ""),
			KeyID: env("FILES_ACCESS_KEY_ID", ""), Secret: env("FILES_SECRET_ACCESS_KEY", "")})
		go app.bridge.files.Run(ctx)
		go func() {
			if err := app.bridge.files.Check(ctx); err != nil {
				log.Printf("files: storage check FAILED: %v", err)
				return
			}
			log.Printf("files: on, bucket %s, storage check ok", bucket)
		}()
	}

	srv := &http.Server{Addr: ":" + env("PORT", "8080"), Handler: app.routes(), ReadHeaderTimeout: 10 * time.Second, WriteTimeout: 60 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	log.Printf("grokbot-bridge listening on %s (%s)", srv.Addr, base)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
