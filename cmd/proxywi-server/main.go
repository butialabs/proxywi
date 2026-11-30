package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/butialabs/proxywi/internal/config"
	internaldns "github.com/butialabs/proxywi/internal/dns"
	"github.com/butialabs/proxywi/internal/server"
	"github.com/butialabs/proxywi/internal/server/gui"
	"github.com/butialabs/proxywi/internal/storage"
	"github.com/butialabs/proxywi/internal/telemetry"
	"github.com/butialabs/proxywi/internal/tunnel"
	"github.com/butialabs/proxywi/internal/version"
	"github.com/pires/go-proxyproto"
	"golang.org/x/crypto/bcrypt"
)

const (
	retentionWindow    = 30 * 24 * time.Hour
	logRetentionWindow = 24 * time.Hour
)

func main() {
	os.Exit(realMain())
}

func realMain() int {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo})))

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	defer func() {
		if r := recover(); r != nil {
			telemetry.Recover(r)
			panic(r)
		}
	}()

	if err := run(ctx); err != nil {
		slog.Error("server exited", "err", err)
		return 1
	}
	return 0
}

func run(ctx context.Context) error {
	ctx, stopWorkers := context.WithCancel(ctx)
	defer stopWorkers()

	cfg, err := config.LoadServer()
	if err != nil {
		return err
	}

	flushSentry, err := telemetry.Init(cfg.SentryDSN, cfg.SentryEnv, version.Version)
	if err != nil {
		return fmt.Errorf("init sentry: %w", err)
	}
	defer flushSentry()

	log := slog.New(telemetry.WrapSlog(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: cfg.LogLevel})))
	slog.SetDefault(log)

	if len(cfg.DoHProviders) > 0 {
		net.DefaultResolver = internaldns.NewDoHResolver(cfg.DoHProviders)
		log.Info("DoH resolver active", "providers", cfg.DoHProviders)
	}
	store, err := storage.Open(ctx, cfg.DataDir)
	if err != nil {
		return err
	}
	defer func() { _ = store.Close() }()

	if err := store.NormalizeLegacyClientNames(ctx); err != nil {
		log.Warn("normalize client names", "err", err)
	}

	if n, err := store.CountAdmins(ctx); err == nil && n == 0 {
		if cfg.AdminUsername == "" || cfg.AdminPassword == "" {
			return errors.New("no admin exists and ADMIN_USERNAME/ADMIN_PASSWORD are not set")
		}
		hash, err := bcrypt.GenerateFromPassword([]byte(cfg.AdminPassword), bcrypt.DefaultCost)
		if err != nil {
			return fmt.Errorf("hash admin password: %w", err)
		}
		email := cfg.AdminUsername
		if !strings.Contains(email, "@") {
			email += "@localhost"
		}
		if err := store.CreateFirstAdmin(ctx, cfg.AdminUsername, email, string(hash)); err != nil {
			return fmt.Errorf("create admin: %w", err)
		}
		log.Info("admin user created from environment", "username", cfg.AdminUsername)
	}

	reg := server.NewRegistry()
	gate := server.DefaultAuthGate(ctx, store, log, cfg.RateLimitMax, cfg.RateLimitWindow)
	hub := server.NewHub()

	control := &server.Control{
		Store:    store,
		Registry: reg,
		Log:      log,
		Hub:      hub,
		OnEvent: func(clientID int64, msg tunnel.MetaMessage) {
			if msg.Type == "metrics" {
				if err := store.AddMetricSample(ctx, clientID, time.Now(), msg.BytesIn, msg.BytesOut, msg.ActiveConns); err != nil {
					log.Warn("persist metrics", "err", err)
				}
			}
		},
	}

	bl := server.NewBlocklist()

	httpProxy := &server.HTTPProxy{
		Registry: reg, Gate: gate, Store: store, Log: log, Hub: hub, Blocklist: bl,
	}
	socksProxy := &server.SOCKSProxy{
		Registry: reg, Gate: gate, Store: store, Log: log, Hub: hub, Blocklist: bl,
		MaxConns: cfg.SOCKSMaxConns,
	}

	fetchHandler := &server.FetchHandler{
		Registry: reg, Gate: gate, Store: store, Log: log, Hub: hub, Blocklist: bl,
	}

	guiApp, err := gui.New(ctx, store, reg, hub, cfg, log)
	if err != nil {
		return err
	}

	controlHandler := control.Handler()

	root := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if server.IsProxyRequest(r) {
			httpProxy.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == "/healthz" {
			_, _ = w.Write([]byte("ok"))
			return
		}
		http.Error(w, "not found", http.StatusNotFound)
	})

	srv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           root,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	guiRouter := guiApp.Router()
	guiHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ws/control" {
			controlHandler.ServeHTTP(w, r)
			return
		}
		if r.URL.Path == "/fetch" {
			fetchHandler.ServeHTTP(w, r)
			return
		}
		guiRouter.ServeHTTP(w, r)
	})

	guiSrv := &http.Server{
		Addr:              cfg.MainAddr,
		Handler:           guiHandler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}

	var lc net.ListenConfig
	httpLn, err := lc.Listen(ctx, "tcp", cfg.HTTPAddr)
	if err != nil {
		return fmt.Errorf("listen http %s: %w", cfg.HTTPAddr, err)
	}
	socksLn, err := lc.Listen(ctx, "tcp", cfg.SOCKSAddr)
	if err != nil {
		return fmt.Errorf("listen socks %s: %w", cfg.SOCKSAddr, err)
	}
	if cfg.ProxyProtocol {
		log.Info("PROXY protocol enabled on proxy listeners", "http", cfg.HTTPAddr, "socks", cfg.SOCKSAddr)
		usePolicy := func(proxyproto.ConnPolicyOptions) (proxyproto.Policy, error) { return proxyproto.USE, nil }
		httpLn = &proxyproto.Listener{Listener: httpLn, ConnPolicy: usePolicy}
		socksLn = &proxyproto.Listener{Listener: socksLn, ConnPolicy: usePolicy}
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 3)

	wg.Go(func() {
		errCh <- serveListener(srv, httpLn, log, "http-proxy")
	})

	wg.Go(func() {
		errCh <- serveHTTP(guiSrv, cfg.MainAddr, log, "gui+control")
	})

	wg.Go(func() {
		log.Info("listening", "addr", cfg.SOCKSAddr, "role", "socks-proxy")
		if err := socksProxy.Serve(ctx, socksLn); err != nil && !errors.Is(err, net.ErrClosed) {
			errCh <- err
		}
	})

	wg.Go(func() { runRetentionSweep(ctx, store, log) })
	wg.Go(func() { runBlocklistRefresh(ctx, cfg, store, bl, log) })

	log.Info("proxywi server up",
		"version", version.Version,
		"log_level", cfg.LogLevel,
		"socks_max_conns", cfg.SOCKSMaxConns,
		"http", cfg.HTTPAddr, "socks", cfg.SOCKSAddr, "main", cfg.MainAddr,
		"main_domain", cfg.MainDomain,
		"retention_days", int(retentionWindow/(24*time.Hour)))

	select {
	case <-ctx.Done():
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("subsystem failed", "err", err)
		}
	}

	stopWorkers()

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	_ = guiSrv.Shutdown(shutdownCtx)
	_ = socksLn.Close()
	wg.Wait()
	return nil
}

func serveHTTP(srv *http.Server, addr string, log *slog.Logger, role string) error {
	log.Info("listening", "addr", addr, "role", role)
	err := srv.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func serveListener(srv *http.Server, ln net.Listener, log *slog.Logger, role string) error {
	log.Info("listening", "addr", ln.Addr().String(), "role", role)
	err := srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func runBlocklistRefresh(ctx context.Context, cfg config.Server, store *storage.Store, bl *server.Blocklist, log *slog.Logger) {
	defer telemetry.RecoverAndLog(log, "blocklist refresh worker")
	if len(cfg.BlockCategories) == 0 {
		return
	}

	if existing, err := store.LoadBlockedDomains(ctx); err == nil && len(existing) > 0 {
		bl.Replace(existing)
		log.Info("blocklist loaded from DB", "domains", len(existing))
	}

	refresh := func() {
		for _, cat := range cfg.BlockCategories {
			select {
			case <-ctx.Done():
				return
			default:
			}
			url := server.DefaultBlocklistURLs[cat]
			if url == "" {
				log.Warn("no blocklist URL configured", "category", cat)
				continue
			}
			fetchCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
			domains, err := server.FetchDomains(fetchCtx, url)
			cancel()
			if err != nil {
				log.Warn("blocklist fetch failed", "category", cat, "err", err)
				continue
			}
			if err := store.DeleteBlockedDomainsByCategory(ctx, cat); err != nil {
				log.Warn("blocklist clear failed", "category", cat, "err", err)
				continue
			}
			if err := store.UpsertBlockedDomains(ctx, domains, cat); err != nil {
				log.Warn("blocklist upsert failed", "category", cat, "err", err)
				continue
			}
			log.Info("blocklist updated", "category", cat, "domains", len(domains))
		}
		if loaded, err := store.LoadBlockedDomains(ctx); err == nil {
			bl.Replace(loaded)
			log.Info("blocklist active", "domains", len(loaded))
		}
	}

	refresh()

	ticker := time.NewTicker(7 * 24 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			refresh()
		}
	}
}

func runRetentionSweep(ctx context.Context, store *storage.Store, log *slog.Logger) {
	defer telemetry.RecoverAndLog(log, "retention sweep worker")
	longSweep := func() {
		cutoff := time.Now().Add(-retentionWindow)
		n, err := store.PurgeOldData(ctx, cutoff)
		if err != nil {
			log.Warn("retention sweep (long)", "err", err)
			return
		}
		if n > 0 {
			log.Info("retention sweep (long) purged rows", "deleted", n, "older_than", cutoff.Format(time.RFC3339))
		}
	}
	logSweep := func() {
		cutoff := time.Now().Add(-logRetentionWindow)
		n, err := store.PurgeProxyEventsOlderThan(ctx, cutoff)
		if err != nil {
			log.Warn("retention sweep (log)", "err", err)
			return
		}
		if n > 0 {
			log.Info("retention sweep (log) purged rows", "deleted", n, "older_than", cutoff.Format(time.RFC3339))
		}
	}

	longSweep()
	logSweep()

	longTicker := time.NewTicker(6 * time.Hour)
	defer longTicker.Stop()
	logTicker := time.NewTicker(15 * time.Minute)
	defer logTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-longTicker.C:
			longSweep()
		case <-logTicker.C:
			logSweep()
		}
	}
}
