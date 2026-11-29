// Command gateway is the Private-mode companion of Bridge for Grok Bot. Its
// owner runs it in their own cloud. It holds the Bot's keys, encrypts and
// decrypts end to end, runs the scan and the judge on plaintext locally, and
// gives the Bot the same MCP tools as the bridge. See docs/gateway.md.
package main

import (
	"context"
	"encoding/hex"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Qovery/grokbot-bridge/gateway"
	"github.com/Qovery/grokbot-bridge/guard"
)

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func required(k string) string {
	v := env(k, "")
	if v == "" {
		log.Fatalf("%s is required (see docs/gateway.md)", k)
	}
	return v
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	botToken, adminToken := required("GATEWAY_TOKEN"), required("GATEWAY_ADMIN_TOKEN")
	if len(botToken) < 32 || len(adminToken) < 32 || botToken == adminToken {
		log.Fatal("GATEWAY_TOKEN and GATEWAY_ADMIN_TOKEN must be different, each at least 32 characters")
	}
	mk, err := hex.DecodeString(required("MASTER_KEY"))
	if err != nil || len(mk) != 32 {
		log.Fatal("MASTER_KEY must be 64 hex characters (openssl rand -hex 32)")
	}
	g, err := gateway.New(ctx, gateway.Config{
		BridgeURL: required("BRIDGE_URL"), BridgeKey: required("BRIDGE_KEY"),
		BotToken: botToken, AdminToken: adminToken,
		DatabaseURL: required("DATABASE_URL"), MasterKey: mk,
		Judge:     guard.NewJudge(env("ANTHROPIC_API_KEY", ""), env("JUDGE_MODEL", "claude-opus-5-5")),
		JudgeMode: env("JUDGE_MODE", "flag"), SharingRules: env("SHARING_RULES", ""),
		AllowPlaintextToHosted: env("ALLOW_PLAINTEXT_TO_HOSTED", "false") == "true",
	})
	if err != nil {
		log.Fatal(err)
	}
	go func() {
		for range time.Tick(12 * time.Hour) {
			if err := g.RotateKeys(context.Background()); err != nil {
				log.Printf("key rotation: %v", err)
			}
		}
	}()
	srv := &http.Server{Addr: ":" + env("PORT", "8080"), Handler: g.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 70 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	log.Printf("gateway for @%s listening on %s", g.Handle(), srv.Addr)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
}
