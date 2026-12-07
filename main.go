package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"dns-block/internal/blocklist"
	"dns-block/internal/config"
	"dns-block/internal/dnsserver"
	"dns-block/internal/externaldns"
	"dns-block/internal/localdns"
	"dns-block/internal/stats"
	"dns-block/internal/webserver"
)

func main() {
	httpAddr := flag.String("http", envOrDefault("DNS_BLOCK_HTTP_ADDR", ":80"), "HTTP listen address for web UI and /metrics")
	dnsAddr := flag.String("dns", envOrDefault("DNS_BLOCK_DNS_ADDR", ":53"), "UDP+TCP DNS listen address (empty disables DNS)")
	allowCIDRs := flag.String("allow-cidrs", envOrDefault("DNS_BLOCK_ALLOW_CIDRS", ""), "Extra comma-separated CIDRs allowed to query DNS")
	webhookAddr := flag.String("webhook", envOrDefault("DNS_BLOCK_WEBHOOK_ADDR", ":8888"), "Kubernetes external-dns Webhook Provider listen address (empty disables)")
	webhookDomains := flag.String("webhook-domains", envOrDefault("DNS_BLOCK_WEBHOOK_DOMAINS", ""), "Comma-separated domain filters for external-dns")
	webhookToken := flag.String("webhook-token", envOrDefault("DNS_BLOCK_WEBHOOK_TOKEN", ""), "Optional Bearer token for external-dns webhook")
	metricsToken := flag.String("metrics-token", envOrDefault("DNS_BLOCK_METRICS_TOKEN", ""), "Optional Bearer token for Prometheus /metrics")
	dataDir := flag.String("data", envOrDefault("DNS_BLOCK_DATA_DIR", config.DefaultDataDir), "Directory for persistent state")
	noAutoSync := flag.Bool("no-auto-sync", false, "Disable automatic blocklist sync on startup")
	flag.Parse()

	log.Println("=== dns-block — DNS AdBlocker, DoH, Local DNS & Kubernetes external-dns ===")

	cfgStore, err := config.NewStore(*dataDir)
	if err != nil {
		log.Fatalf("[init] failed to open config store in %s: %v", *dataDir, err)
	}
	if domains := parseCSVDomains(*webhookDomains); len(domains) > 0 {
		_ = cfgStore.Update(func(c *config.AppConfig) { c.WebhookDomains = domains })
	}

	localStore, err := localdns.NewStore(*dataDir)
	if err != nil {
		log.Fatalf("[init] failed to open local DNS store in %s: %v", *dataDir, err)
	}

	sessions := config.NewSessionStore()
	statsEngine := stats.NewEngine(cfgStore)
	blEngine := blocklist.NewEngine(cfgStore)

	dnsSrv := dnsserver.NewServer(cfgStore, blEngine, statsEngine, *dnsAddr, detectLocalIP)
	dnsSrv.SetLocalDNS(localStore)
	if strings.TrimSpace(*allowCIDRs) != "" {
		if err := dnsSrv.AddAllowedCIDRs(strings.Split(*allowCIDRs, ",")); err != nil {
			log.Fatalf("[init] invalid -allow-cidrs: %v", err)
		}
	}
	blEngine.SetOnSyncDone(dnsSrv.ClearCache)

	snap := cfgStore.Snapshot()
	apSetupMode := !snap.AccountCreated || !snap.WifiConfigured
	dnsSrv.SetCaptiveMode(apSetupMode)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	if *dnsAddr != "" {
		if err := dnsSrv.Start(ctx); err != nil {
			log.Printf("[dns] warning: could not bind %s (%v) — run with elevated privileges or use -dns :5353", *dnsAddr, err)
		}
	}

	webSrv := webserver.NewServer(cfgStore, sessions, statsEngine, blEngine, dnsSrv, webserver.Options{
		LocalIPFn:    detectLocalIP,
		LocalDNS:     localStore,
		WebhookAddr:  *webhookAddr,
		MetricsToken: *metricsToken,
		APSetupMode:  apSetupMode,
		OnFinish: func() {
			time.Sleep(500 * time.Millisecond)
			if !*noAutoSync && blEngine.TotalDomains() == 0 {
				blEngine.StartSyncAsync(true)
			}
		},
		OnReboot: func() {
			log.Println("[sys] reloading services...")
			dnsSrv.NotifyUpstreamConfigChanged()
			blEngine.ReloadCustomRules()
			blEngine.RebuildBuiltinDomains()
			_ = localStore.Load()
		},
	})

	httpServer := &http.Server{
		Addr:              *httpAddr,
		Handler:           webSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	var webhookServer *http.Server
	if *webhookAddr != "" {
		wh := externaldns.NewWebhookServer(
			localStore,
			func() []string { return cfgStore.Snapshot().WebhookDomains },
			*webhookToken,
			dnsSrv.ClearCache,
		)
		webhookServer = &http.Server{
			Addr:              *webhookAddr,
			Handler:           wh.Handler(),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			log.Printf("[external-dns] Webhook Provider v1 listening on http://%s%s", detectLocalIP(), *webhookAddr)
			if err := webhookServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("[external-dns] webhook server error on %s: %v", *webhookAddr, err)
			}
		}()
	}

	go runMaintenanceLoop(ctx, cfgStore, statsEngine, blEngine, apSetupMode, *noAutoSync)

	localIP := detectLocalIP().String()
	modeLabel := "UDP/TCP 53"
	if snap.UpstreamMode == 0 {
		modeLabel = "DoH (HTTPS)"
	}
	log.Printf("[net] web UI: http://%s%s | local IP: %s | hostname: %s.local", localIP, *httpAddr, localIP, snap.Hostname)
	log.Printf("[dns] upstream: %s | blocklist domains: %d | data dir: %s", modeLabel, blEngine.TotalDomains(), *dataDir)

	go func() {
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("[http] server failed on %s: %v", *httpAddr, err)
		}
	}()

	<-ctx.Done()
	log.Println("[sys] shutting down...")

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	_ = httpServer.Shutdown(shutdownCtx)
	if webhookServer != nil {
		_ = webhookServer.Shutdown(shutdownCtx)
	}
	dnsSrv.Stop()
	statsEngine.SaveToDisk()
	log.Println("[sys] shutdown complete")
}

func runMaintenanceLoop(
	ctx context.Context,
	cfgStore *config.Store,
	statsEngine *stats.Engine,
	blEngine *blocklist.Engine,
	apSetupMode bool,
	noAutoSync bool,
) {
	snap := cfgStore.Snapshot()
	if !noAutoSync && !apSetupMode && (blEngine.TotalDomains() == 0 || snap.LastSyncEpoch == 0) {
		timer := time.NewTimer(4 * time.Second)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
			blEngine.RequestBackgroundSync(false)
		}
	}

	syncTicker := time.NewTicker(10 * time.Minute)
	saveTicker := time.NewTicker(1 * time.Minute)
	defer syncTicker.Stop()
	defer saveTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-saveTicker.C:
			statsEngine.PeriodicSave()
		case <-syncTicker.C:
			cur := cfgStore.Snapshot()
			if !cur.AccountCreated || !cur.WifiConfigured || cur.AutoUpdateMode == 0 || blEngine.IsSyncRunning() {
				continue
			}
			intervalSec := uint32(86400)
			if cur.AutoUpdateMode == 2 {
				intervalSec = 7 * 86400
			}
			nowSec := uint32(time.Now().Unix())
			if cur.LastSyncEpoch == 0 || (nowSec >= cur.LastSyncEpoch && nowSec-cur.LastSyncEpoch >= intervalSec) {
				log.Println("[sync] starting scheduled blocklist update")
				blEngine.StartSyncAsync(true)
			}
		}
	}
}

func envOrDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func parseCSVDomains(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if d := strings.ToLower(strings.Trim(strings.TrimSpace(part), ".")); d != "" {
			out = append(out, d)
		}
	}
	return out
}

func detectLocalIP() net.IP {
	// Determine outbound interface IP without actually sending traffic
	if conn, err := net.Dial("udp4", "1.1.1.1:53"); err == nil {
		defer conn.Close()
		if addr, ok := conn.LocalAddr().(*net.UDPAddr); ok && addr.IP != nil && !addr.IP.IsLoopback() {
			return addr.IP.To4()
		}
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return net.IPv4(127, 0, 0, 1)
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok {
				if v4 := ipNet.IP.To4(); v4 != nil && !v4.IsLoopback() {
					return v4
				}
			}
		}
	}
	return net.IPv4(127, 0, 0, 1)
}
