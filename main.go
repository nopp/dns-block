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

func envOrDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func detectLocalIP() net.IP {
	// Preferred: determine outbound interface IP without sending packets
	conn, err := net.Dial("udp4", "1.1.1.1:53")
	if err == nil {
		defer conn.Close()
		if addr, ok := conn.LocalAddr().(*net.UDPAddr); ok && addr.IP != nil && !addr.IP.IsLoopback() {
			return addr.IP.To4()
		}
	}
	// Fallback: first non-loopback IPv4 interface
	ifaces, err := net.Interfaces()
	if err == nil {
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
	}
	return net.IPv4(127, 0, 0, 1)
}

func main() {
	httpAddr := flag.String("http", envOrDefault("DNS_BLOCK_HTTP_ADDR", ":80"), "Endereço HTTP do painel web (ex: :80 ou :8080)")
	dnsAddr := flag.String("dns", envOrDefault("DNS_BLOCK_DNS_ADDR", ":53"), "Endereço UDP+TCP do servidor DNS (ex: :53 ou :5353; vazio para desativar)")
	allowCIDRs := flag.String("allow-cidrs", envOrDefault("DNS_BLOCK_ALLOW_CIDRS", ""), "Sub-redes extras permitidas no DNS separadas por vírgula (ex: 2804:1234::/64,10.42.0.0/16)")
	webhookAddr := flag.String("webhook", envOrDefault("DNS_BLOCK_WEBHOOK_ADDR", ":8888"), "Endereço HTTP do Webhook Provider para Kubernetes external-dns (vazio para desativar)")
	webhookDomains := flag.String("webhook-domains", envOrDefault("DNS_BLOCK_WEBHOOK_DOMAINS", ""), "Filtro de domínios do external-dns separados por vírgula (ex: home.arpa,k8s.local)")
	webhookToken := flag.String("webhook-token", envOrDefault("DNS_BLOCK_WEBHOOK_TOKEN", ""), "Token Bearer opcional para autenticar o external-dns webhook")
	metricsToken := flag.String("metrics-token", envOrDefault("DNS_BLOCK_METRICS_TOKEN", ""), "Token Bearer opcional para proteger o endpoint /metrics do Prometheus")
	dataDir := flag.String("data", envOrDefault("DNS_BLOCK_DATA_DIR", "data"), "Diretório de persistência (config, stats, blocklist, local_dns)")
	noAutoSync := flag.Bool("no-auto-sync", false, "Desativa sincronização automática de listas no boot")
	flag.Parse()

	log.Println("=== dns-block (Go) — DNS AdBlocker, DoH, Local DNS & Kubernetes external-dns ===")

	cfgStore, err := config.NewStore(*dataDir)
	if err != nil {
		log.Fatalf("[INIT] Erro ao inicializar configuração em %s: %v", *dataDir, err)
	}
	if strings.TrimSpace(*webhookDomains) != "" {
		var parsed []string
		for _, part := range strings.Split(*webhookDomains, ",") {
			if d := strings.ToLower(strings.Trim(strings.TrimSpace(part), ".")); d != "" {
				parsed = append(parsed, d)
			}
		}
		if len(parsed) > 0 {
			_ = cfgStore.Update(func(c *config.AppConfig) {
				c.WebhookDomains = parsed
			})
		}
	}

	localStore, err := localdns.NewStore(*dataDir)
	if err != nil {
		log.Fatalf("[INIT] Erro ao inicializar DNS local em %s: %v", *dataDir, err)
	}

	sessions := config.NewSessionStore()
	statsEngine := stats.NewEngine(cfgStore)
	blEngine := blocklist.NewEngine(cfgStore)

	dnsSrv := dnsserver.NewServer(cfgStore, blEngine, statsEngine, *dnsAddr, detectLocalIP)
	dnsSrv.SetLocalDNS(localStore)
	if strings.TrimSpace(*allowCIDRs) != "" {
		if err := dnsSrv.AddAllowedCIDRs(strings.Split(*allowCIDRs, ",")); err != nil {
			log.Fatalf("[INIT] Erro em -allow-cidrs: %v", err)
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
			log.Printf("[DNS] Aviso: não foi possível abrir %s (%v). Dica: rode com sudo ou use -dns :5353", *dnsAddr, err)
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
			log.Println("[SYS] Recarregando serviços...")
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
			log.Printf("[EXTERNAL-DNS] Webhook Provider v1 ativo em http://%s%s", detectLocalIP().String(), *webhookAddr)
			if err := webhookServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Printf("[EXTERNAL-DNS] Erro no webhook server em %s: %v", *webhookAddr, err)
			}
		}()
	}

	// Background 24/7 maintenance tasks (boot sync, scheduled blocklist updates, periodic stats save)
	go func() {
		if !*noAutoSync && !apSetupMode && (blEngine.TotalDomains() == 0 || snap.LastSyncEpoch == 0) {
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
				var intervalSec uint32 = 86400
				if cur.AutoUpdateMode == 2 {
					intervalSec = 7 * 86400
				}
				nowSec := uint32(time.Now().Unix())
				if cur.LastSyncEpoch == 0 || (nowSec >= cur.LastSyncEpoch && nowSec-cur.LastSyncEpoch >= intervalSec) {
					log.Println("[SYNC] Atualizacao automatica agendada iniciada...")
					blEngine.StartSyncAsync(true)
				}
			}
		}
	}()

	localIP := detectLocalIP().String()
	log.Printf("[NET] Painel Web: http://%s%s | IP Local: %s | Hostname: %s.local", localIP, *httpAddr, localIP, snap.Hostname)
	log.Printf("[DNS] Modo: %s | Domínios bloqueáveis: %d | Dados em: %s",
		map[bool]string{true: "DoH (HTTPS Privado)", false: "UDP 53"}[snap.UpstreamMode == 0],
		blEngine.TotalDomains(),
		*dataDir,
	)

	go func() {
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("[HTTP] Erro ao iniciar servidor web em %s: %v", *httpAddr, err)
		}
	}()

	<-ctx.Done()
	log.Println("[SYS] Encerrando dns-block...")

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutdownCancel()
	_ = httpServer.Shutdown(shutdownCtx)
	if webhookServer != nil {
		_ = webhookServer.Shutdown(shutdownCtx)
	}
	dnsSrv.Stop()
	statsEngine.SaveToDisk()
	log.Println("[SYS] Encerrado com segurança.")
}
