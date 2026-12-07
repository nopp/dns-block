package blocklist

import (
	"bufio"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"time"

	"dns-block/internal/config"
)

type SyncProgress struct {
	Running           bool   `json:"running"`
	Done              bool   `json:"done"`
	HadError          bool   `json:"hadError"`
	Phase             uint8  `json:"phase"` // 0=idle, 1=downloading, 2=saving, 4=done
	CurrentListIdx    uint8  `json:"currentListIdx"`
	TotalEnabledLists uint8  `json:"totalEnabledLists"`
	LinesParsed       uint32 `json:"linesParsed"`
	DomainsCollected  uint32 `json:"domainsCollected"`
	UniqueDomains     uint32 `json:"uniqueDomains"`
	CurrentListName   string `json:"-"`
	Message           string `json:"message"`
}

func (e *Engine) SyncStatus() SyncProgress {
	e.syncMu.Lock()
	defer e.syncMu.Unlock()
	return e.syncProg
}

func (e *Engine) IsSyncRunning() bool {
	e.syncMu.Lock()
	defer e.syncMu.Unlock()
	return e.syncProg.Running
}

func (e *Engine) StartSyncAsync(fullRebuild bool) bool {
	e.syncMu.Lock()
	if e.syncProg.Running {
		e.syncMu.Unlock()
		return false
	}
	doFull := fullRebuild || e.TotalDomains() == 0
	e.syncProg = SyncProgress{
		Running:         true,
		Phase:           1,
		CurrentListName: "Iniciando...",
		Message:         "Baixando listas completas em segundo plano...",
	}
	e.syncMu.Unlock()

	go e.runSyncLoop(doFull)
	return true
}

// RequestBackgroundSync starts a sync immediately or queues one follow-up pass if already running.
func (e *Engine) RequestBackgroundSync(fullRebuild bool) bool {
	e.syncMu.Lock()
	if e.syncProg.Running {
		e.resyncRequested = true
		if fullRebuild {
			e.resyncFullRebuild = true
		}
		e.syncMu.Unlock()
		return true
	}
	doFull := fullRebuild || e.resyncFullRebuild
	e.resyncRequested = false
	e.resyncFullRebuild = false
	e.syncMu.Unlock()

	return e.StartSyncAsync(doFull)
}

func (e *Engine) runSyncLoop(fullRebuild bool) {
	e.runSyncPipeline(fullRebuild)
	for {
		e.syncMu.Lock()
		if !e.resyncRequested {
			e.syncMu.Unlock()
			return
		}
		nextFull := e.resyncFullRebuild
		e.resyncRequested = false
		e.resyncFullRebuild = false
		e.syncProg = SyncProgress{
			Running:         true,
			Phase:           1,
			CurrentListName: "Iniciando...",
			Message:         "Baixando listas completas em segundo plano...",
		}
		e.syncMu.Unlock()

		e.runSyncPipeline(nextFull)
	}
}

type pendingDownload struct {
	name    string
	url     string
	listIdx int // >= 0 for user blocklists, -1 for built-in tracker/category lists
}

func (e *Engine) runSyncPipeline(fullRebuild bool) {
	snap := e.cfg.Snapshot()

	e.mu.RLock()
	oldCount := len(e.domains)
	syncedNative := e.syncedNativeMask
	syncedCat := e.syncedCategoriesMask
	e.mu.RUnlock()

	incremental := !fullRebuild && oldCount > 0
	queue := e.collectPendingDownloads(snap, incremental, syncedNative, syncedCat)

	e.syncMu.Lock()
	e.syncProg.TotalEnabledLists = uint8(len(queue))
	e.syncMu.Unlock()

	if incremental && len(queue) == 0 {
		e.finishSync(uint32(oldCount), false, fmt.Sprintf("Concluido! %d dominios ativos nas listas", oldCount))
		return
	}

	modeLabel := "full"
	if incremental {
		modeLabel = "incremental"
	}
	log.Printf("[sync] pipeline started (%s) | pending lists: %d", modeLabel, len(queue))

	merged := make(map[string]struct{}, oldCount+16384)
	if incremental {
		e.mu.RLock()
		maps.Copy(merged, e.domains)
		e.mu.RUnlock()
	}

	for i, item := range queue {
		step := uint8(i + 1)
		e.setSyncStep(step, item.name, fmt.Sprintf("Baixando (%d/%d): %s", step, len(queue), item.name))

		count, httpCode := e.streamDownloadDomains(item.url, merged)
		if item.listIdx < 0 {
			continue
		}
		e.cfg.SetListStatus(item.listIdx, httpCode)
		if httpCode == http.StatusOK && count > 0 {
			nowSec := uint32(time.Now().Unix())
			idx := item.listIdx
			_ = e.cfg.Update(func(c *config.AppConfig) {
				if idx < len(c.Lists) {
					c.Lists[idx].DomainCount = count
					c.Lists[idx].LastUpdated = nowSec
				}
			})
		}
	}

	// Keep existing blocklist intact if every download failed
	e.syncMu.Lock()
	collected := e.syncProg.DomainsCollected
	e.syncMu.Unlock()
	if collected == 0 && len(queue) > 0 && oldCount > 0 {
		e.finishSync(uint32(oldCount), true, "Falha ao baixar listas. Lista anterior mantida.")
		return
	}

	e.syncMu.Lock()
	e.syncProg.Phase = 2
	e.syncProg.UniqueDomains = uint32(len(merged))
	e.syncProg.Message = "Salvando lista consolidada em disco..."
	e.syncMu.Unlock()

	writtenBytes, err := e.saveBlocklistToDisk(merged)
	if err != nil {
		log.Printf("[sync] failed to save blocklist.txt: %v", err)
		e.finishSync(0, true, "Erro ao gravar arquivo de dominios em disco")
		return
	}

	e.mu.Lock()
	e.domains = merged
	e.listBytes = writtenBytes
	e.syncedNativeMask = snap.NativeTrackersMask
	e.syncedCategoriesMask = snap.CategoriesMask
	e.mu.Unlock()

	_ = e.cfg.Update(func(c *config.AppConfig) {
		c.LastSyncEpoch = uint32(time.Now().Unix())
	})

	cb := e.finishSync(uint32(len(merged)), false, fmt.Sprintf("Concluido! %d dominios unicos carregados", len(merged)))
	if cb != nil {
		cb()
	}
	log.Printf("[sync] finished: %d unique domains (%d bytes)", len(merged), writtenBytes)
}

func (e *Engine) collectPendingDownloads(snap config.AppConfig, incremental bool, syncedNative, syncedCat uint16) []pendingDownload {
	var queue []pendingDownload

	for i, l := range snap.Lists {
		if !l.Enabled || l.URL == "" {
			e.cfg.SetListStatus(i, 0)
			idx := i
			_ = e.cfg.Update(func(c *config.AppConfig) {
				if idx < len(c.Lists) {
					c.Lists[idx].DomainCount = 0
				}
			})
			continue
		}
		if incremental && l.LastUpdated > 0 && l.DomainCount > 0 {
			continue
		}
		queue = append(queue, pendingDownload{name: l.Name, url: l.URL, listIdx: i})
	}

	for s := 0; s < config.MaxNativeTrackers; s++ {
		if snap.NativeTrackersMask&(1<<uint(s)) == 0 || NativeTrackerURLs[s] == "" {
			continue
		}
		if incremental && syncedNative&(1<<uint(s)) != 0 {
			continue
		}
		queue = append(queue, pendingDownload{name: NativeTrackerNames[s], url: NativeTrackerURLs[s], listIdx: -1})
	}

	for c := 0; c < config.MaxCategories; c++ {
		if snap.CategoriesMask&(1<<uint(c)) == 0 || CategoryURLs[c] == "" {
			continue
		}
		if incremental && syncedCat&(1<<uint(c)) != 0 {
			continue
		}
		queue = append(queue, pendingDownload{name: CategoryNames[c], url: CategoryURLs[c], listIdx: -1})
	}

	return queue
}

func (e *Engine) finishSync(unique uint32, hadErr bool, msg string) func() {
	e.syncMu.Lock()
	defer e.syncMu.Unlock()

	e.syncProg.Phase = 4
	e.syncProg.Done = true
	e.syncProg.Running = false
	if hadErr {
		e.syncProg.HadError = true
	}
	if unique > 0 {
		e.syncProg.UniqueDomains = unique
	}
	e.syncProg.Message = msg
	return e.onSyncDone
}

func (e *Engine) setSyncStep(idx uint8, name, msg string) {
	e.syncMu.Lock()
	e.syncProg.CurrentListIdx = idx
	e.syncProg.CurrentListName = name
	e.syncProg.Message = msg
	e.syncMu.Unlock()
}

func (e *Engine) markSyncError(msg string) {
	e.syncMu.Lock()
	e.syncProg.HadError = true
	e.syncProg.Message = msg
	e.syncMu.Unlock()
}

func (e *Engine) streamDownloadDomains(rawURL string, dest map[string]struct{}) (uint32, int16) {
	e.syncMu.Lock()
	client := e.httpClient
	e.syncMu.Unlock()

	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		e.markSyncError(fmt.Sprintf("URL invalida: %s", rawURL))
		return 0, -101
	}
	req.Header.Set("User-Agent", "dns-block/1.0")

	resp, err := client.Do(req)
	if err != nil {
		e.markSyncError(fmt.Sprintf("Erro de rede ao baixar %s", rawURL))
		return 0, -1
	}
	defer resp.Body.Close()

	httpCode := int16(resp.StatusCode)
	if resp.StatusCode != http.StatusOK {
		e.markSyncError(fmt.Sprintf("Erro HTTP %d ao baixar lista", resp.StatusCode))
		return 0, httpCode
	}

	var listDomains, batchLines, batchDomains uint32
	flushProgress := func() {
		if batchLines == 0 && batchDomains == 0 {
			return
		}
		e.syncMu.Lock()
		e.syncProg.LinesParsed += batchLines
		e.syncProg.DomainsCollected += batchDomains
		e.syncMu.Unlock()
		batchLines, batchDomains = 0, 0
	}

	reader := bufio.NewReaderSize(resp.Body, 64*1024)
	for {
		line, err := reader.ReadString('\n')
		if len(line) > 0 {
			batchLines++
			if dom, ok := ExtractDomainFromLine(line); ok {
				dest[dom] = struct{}{}
				listDomains++
				batchDomains++
			}
			if batchLines >= 1024 {
				flushProgress()
			}
		}
		if err != nil {
			if err != io.EOF {
				log.Printf("[sync] read warning for %s: %v", rawURL, err)
			}
			break
		}
	}
	flushProgress()

	log.Printf("[sync] GET %s -> HTTP %d (%d domains)", rawURL, resp.StatusCode, listDomains)
	return listDomains, httpCode
}
