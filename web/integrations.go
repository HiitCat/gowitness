package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"
	"github.com/sensepost/gowitness/internal/version"
	"github.com/sensepost/gowitness/pkg/log"
	"gorm.io/gorm"
)

// Integrations connect external services to gowitness, for example
// gowitness-redamon-integration. Each integration has its own key (gwint_...),
// accepted only on /api/integrations/self, where it reports its state, waits
// for "Sync now" requests, filters out the URLs gowitness already knows and
// starts labelled scans. INTEGRATIONS.md documents this API.

const (
	integrationOnlineFor = 2 * time.Minute // seen this recently: online
	defaultWaitSeconds   = 50
	maxWaitSeconds       = 55 // below the 60 s read timeout of common reverse proxies
	maxFilterURLs        = 20000
	maxIntegrationName   = 64
	maxStatusVersion     = 64
	maxStatusMessage     = 512
	maxStatusStats       = 20
	maxStatValue         = 128
)

var integrationStates = []string{"starting", "idle", "syncing", "scanning", "error", "stopped"}

// integration is a connected service (table integrations)
type integration struct {
	ID            uint   `gorm:"primaryKey"`
	Name          string `gorm:"size:64;uniqueIndex"`
	KeyID         uint   `gorm:"index"`
	CreatedAt     time.Time
	LastSeenAt    *time.Time
	Version       string `gorm:"size:64"`
	State         string `gorm:"size:16"`
	Message       string `gorm:"size:512"`
	LastSyncAt    *time.Time
	Stats         string // JSON object reported by the integration, in its order
	SyncRequested bool
}

func (integration) TableName() string { return "integrations" }

func (in *integration) source() string { return "integration:" + in.Name }

// Integrations serves the integration API and the Integrations tab
type Integrations struct {
	db       *gorm.DB
	auth     *Auth
	scanner  *Scanner
	activity *Activity

	mu   sync.Mutex
	wake map[uint]chan struct{} // closed to wake the waiting long polls of an integration
}

// NewIntegrations prepares the integrations table
func NewIntegrations(db *gorm.DB, auth *Auth, scanner *Scanner, activity *Activity) (*Integrations, error) {
	if err := db.AutoMigrate(&integration{}); err != nil {
		return nil, err
	}
	return &Integrations{db: db, auth: auth, scanner: scanner, activity: activity, wake: map[uint]chan struct{}{}}, nil
}

func (i *Integrations) wakeChan(id uint) chan struct{} {
	i.mu.Lock()
	defer i.mu.Unlock()
	ch, ok := i.wake[id]
	if !ok {
		ch = make(chan struct{})
		i.wake[id] = ch
	}
	return ch
}

func (i *Integrations) signal(id uint) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if ch, ok := i.wake[id]; ok {
		close(ch)
		delete(i.wake, id)
	}
}

// consumeSync clears a pending sync request; true if there was one
func (i *Integrations) consumeSync(id uint) bool {
	var affected int64
	err := withRetry(func() error {
		res := i.db.Model(&integration{}).Where("id = ? AND sync_requested = ?", id, true).Update("sync_requested", false)
		affected = res.RowsAffected
		return res.Error
	})
	if err != nil {
		log.Warn("could not read a sync request", "integration", id, "err", err)
	}
	return affected == 1
}

func (i *Integrations) find(id uint) (*integration, error) {
	var in integration
	if err := i.db.Limit(1).Find(&in, id).Error; err != nil {
		return nil, err
	}
	if in.ID == 0 {
		return nil, nil
	}
	return &in, nil
}

func (i *Integrations) all() ([]integration, error) {
	var list []integration
	err := i.db.Order("name").Find(&list).Error
	return list, err
}

// ---- integration API, authenticated by an integration key

type integrationCtxKey struct{}

func current(r *http.Request) *integration {
	in, _ := r.Context().Value(integrationCtxKey{}).(*integration)
	return in
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

// decodeBody reads a JSON body of at most limit bytes
func decodeBody(w http.ResponseWriter, r *http.Request, limit int64, v any) bool {
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit)).Decode(v); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("body too large: %d bytes at most", limit))
		} else {
			writeError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		}
		return false
	}
	return true
}

// RequireIntegration resolves the integration of the key, or answers 401
func (i *Integrations) RequireIntegration(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		keyID, _ := r.Context().Value(keyIDCtx).(uint)
		var in integration
		if keyID != 0 {
			if err := i.db.Where("key_id = ?", keyID).Limit(1).Find(&in).Error; err != nil {
				writeError(w, http.StatusInternalServerError, "could not read the integration")
				return
			}
		}
		if in.ID == 0 {
			writeError(w, http.StatusUnauthorized, "unauthorized: send an integration key (gwint_...) as X-API-Key or Authorization: Bearer")
			return
		}
		if !in.online() { // never seen, offline or stopped until now
			i.activity.add("info", in.source(), "Connected.")
		}
		now := time.Now()
		if err := withRetry(func() error {
			return i.db.Model(&integration{}).Where("id = ?", in.ID).Update("last_seen_at", now).Error
		}); err != nil {
			log.Warn("could not update the integration", "integration", in.Name, "err", err)
		}
		in.LastSeenAt = &now
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), integrationCtxKey{}, &in)))
	})
}

// Whoami describes the integration of the key and the server limits
func (i *Integrations) Whoami(w http.ResponseWriter, r *http.Request) {
	in := current(r)
	writeJSON(w, http.StatusOK, map[string]any{
		"id": in.ID, "name": in.Name, "created_at": in.CreatedAt.UTC().Format(time.RFC3339),
		"gowitness_version": version.Version,
		"limits": map[string]any{
			"max_urls_per_scan": maxScanTargets, "max_filter_urls": maxFilterURLs,
			"max_wait_seconds": maxWaitSeconds, "scans_running_at_once": maxRunningScans,
			"max_label_length": maxLabelLength,
		},
	})
}

type statusReport struct {
	Version    string          `json:"version"`
	State      string          `json:"state"`
	Message    string          `json:"message"`
	LastSyncAt *time.Time      `json:"last_sync_at"`
	Stats      json.RawMessage `json:"stats"` // kept as sent, to show the stats in their order
}

func (s *statusReport) check() error {
	if !slices.Contains(integrationStates, s.State) {
		return fmt.Errorf("state must be one of %s", strings.Join(integrationStates, ", "))
	}
	if len(s.Version) > maxStatusVersion {
		return fmt.Errorf("version: %d characters at most", maxStatusVersion)
	}
	if utf8.RuneCountInString(s.Message) > maxStatusMessage {
		s.Message = string([]rune(s.Message)[:maxStatusMessage-1]) + "…"
	}
	if len(s.Stats) == 0 || string(s.Stats) == "null" {
		s.Stats = json.RawMessage("{}")
	}
	var stats map[string]any
	if err := json.Unmarshal(s.Stats, &stats); err != nil {
		return errors.New("stats: an object of names and values")
	}
	if len(stats) > maxStatusStats {
		return fmt.Errorf("stats: %d entries at most", maxStatusStats)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, s.Stats); err == nil {
		s.Stats = compact.Bytes()
	}
	for k, v := range stats {
		if k == "" || len(k) > maxIntegrationName {
			return fmt.Errorf("stats: keys of 1 to %d characters", maxIntegrationName)
		}
		switch val := v.(type) {
		case float64, bool, nil:
		case string:
			if len(val) > maxStatValue {
				return fmt.Errorf("stats.%s: %d characters at most", k, maxStatValue)
			}
		default:
			return fmt.Errorf("stats.%s: a string, a number or a boolean", k)
		}
	}
	return nil
}

// ReportStatus stores the state reported by the integration
func (i *Integrations) ReportStatus(w http.ResponseWriter, r *http.Request) {
	in := current(r)
	var report statusReport
	if !decodeBody(w, r, 64<<10, &report) {
		return
	}
	if err := report.check(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	updates := map[string]any{
		"version": report.Version, "state": report.State, "message": report.Message, "stats": string(report.Stats),
	}
	if report.LastSyncAt != nil {
		updates["last_sync_at"] = report.LastSyncAt.UTC()
	}
	if err := withRetry(func() error {
		return i.db.Model(&integration{}).Where("id = ?", in.ID).Updates(updates).Error
	}); err != nil {
		writeError(w, http.StatusInternalServerError, "could not store the status")
		return
	}
	i.journal(in, report)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// journal records a status report that says something new
func (i *Integrations) journal(in *integration, report statusReport) {
	if report.State == in.State && report.Message == in.Message {
		return
	}
	level := "info"
	switch report.State {
	case "error":
		level = "error"
	case "stopped":
		level = "warn"
	}
	msg := report.Message
	if msg == "" {
		msg = "no message"
	}
	switch report.State {
	case "syncing":
		i.activity.add(level, in.source(), "Sync started: %s", msg)
	case "starting", "stopped":
		i.activity.add(level, in.source(), "%s: %s", strings.ToUpper(report.State[:1])+report.State[1:], msg)
	default:
		i.activity.add(level, in.source(), "%s", msg)
	}
}

// Wait holds the request until a sync is requested in the Integrations tab,
// or until the timeout: {"sync": true} or {"sync": false}
func (i *Integrations) Wait(w http.ResponseWriter, r *http.Request) {
	in := current(r)
	seconds := defaultWaitSeconds
	if v := r.URL.Query().Get("timeout"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			writeError(w, http.StatusBadRequest, "timeout: a number of seconds")
			return
		}
		seconds = min(n, maxWaitSeconds)
	}

	ch := i.wakeChan(in.ID) // before the check, so that no request is missed
	if i.consumeSync(in.ID) {
		writeJSON(w, http.StatusOK, map[string]bool{"sync": true})
		return
	}
	timer := time.NewTimer(time.Duration(seconds) * time.Second)
	defer timer.Stop()
	select {
	case <-ch:
		writeJSON(w, http.StatusOK, map[string]bool{"sync": i.consumeSync(in.ID)})
	case <-timer.C:
		writeJSON(w, http.StatusOK, map[string]bool{"sync": false})
	case <-r.Context().Done():
	}
}

// Filter answers which URLs gowitness does not know yet
func (i *Integrations) Filter(w http.ResponseWriter, r *http.Request) {
	var body struct {
		URLs             []string `json:"urls"`
		RescanAfterHours float64  `json:"rescan_after_hours"`
		RetryAfterHours  *float64 `json:"retry_after_hours"`
	}
	if !decodeBody(w, r, 8<<20, &body) {
		return
	}
	retry := 24.0
	if body.RetryAfterHours != nil {
		retry = *body.RetryAfterHours
	}
	switch {
	case len(body.URLs) > maxFilterURLs:
		writeError(w, http.StatusBadRequest, fmt.Sprintf("urls: %d at most per call", maxFilterURLs))
		return
	case body.RescanAfterHours < 0 || retry < 0 || math.IsNaN(body.RescanAfterHours) || math.IsNaN(retry):
		writeError(w, http.StatusBadRequest, "rescan_after_hours and retry_after_hours must be positive")
		return
	}
	hours := func(h float64) time.Duration { return time.Duration(min(h, 24*365*10) * float64(time.Hour)) }
	fresh, invalid, known, err := i.scanner.FilterNew(body.URLs, hours(body.RescanAfterHours), hours(retry))
	if err != nil {
		log.Error("could not filter URLs", "integration", current(r).Name, "err", err)
		writeError(w, http.StatusInternalServerError, "could not read the database")
		return
	}
	if fresh == nil {
		fresh = []string{}
	}
	if invalid == nil {
		invalid = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"new": fresh, "known": known, "invalid": invalid, "total": len(body.URLs)})
}

// StartScan queues a scan of the integration
func (i *Integrations) StartScan(w http.ResponseWriter, r *http.Request) {
	in := current(r)
	var body struct {
		scanSources
		Label   *string      `json:"label"`
		Options *scanOptions `json:"options"`
	}
	if !decodeBody(w, r, 16<<20, &body) {
		return
	}
	label := in.Name // by default, results are labelled with the integration name
	if body.Label != nil {
		label = *body.Label
	}
	targets, sources, err := body.targets()
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	job, err := i.scanner.Start(targets, sources, body.Options, in.source(), label)
	if errors.Is(err, errQueueFull) {
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusTooManyRequests, err.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusAccepted, job.view(false))
}

// ListScans lists the recent scans of the integration, newest first
func (i *Integrations) ListScans(w http.ResponseWriter, r *http.Request) {
	in := current(r)
	scans := []scanView{}
	for _, j := range i.scanner.Jobs() {
		if v := j.view(false); v.Source == in.source() {
			scans = append(scans, v)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"scans": scans})
}

// ScanStatus reports one scan of the integration, with its result ids
func (i *Integrations) ScanStatus(w http.ResponseWriter, r *http.Request) {
	in := current(r)
	j := i.scanner.Job(chi.URLParam(r, "id"))
	if j == nil || j.view(false).Source != in.source() {
		writeError(w, http.StatusNotFound, "unknown scan: scans are kept in memory, the list is lost when gowitness restarts")
		return
	}
	writeJSON(w, http.StatusOK, j.view(true))
}

// ---- the Integrations tab

type statItem struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type integrationView struct {
	ID          uint       `json:"id"`
	Name        string     `json:"name"`
	Status      string     `json:"status"` // online, offline, never, error
	StatusLabel string     `json:"status_label"`
	PillClass   string     `json:"pill_class"`
	Version     string     `json:"version"`
	Message     string     `json:"message"`
	LastSeen    string     `json:"last_seen"`
	LastSync    string     `json:"last_sync"`
	Details     string     `json:"details"`
	Stats       []statItem `json:"stats"`
	SyncPending bool       `json:"sync_pending"`
	Created     string     `json:"created"`
}

// ago is a short relative time
func ago(t *time.Time) string {
	if t == nil || t.IsZero() {
		return "never"
	}
	d := time.Since(*t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return fmt.Sprintf("%d min ago", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d h ago", int(d.Hours()))
	}
	return fmt.Sprintf("%d days ago", int(d.Hours()/24))
}

func (in *integration) online() bool {
	return in.LastSeenAt != nil && time.Since(*in.LastSeenAt) < integrationOnlineFor && in.State != "stopped"
}

func (in *integration) view() integrationView {
	v := integrationView{
		ID: in.ID, Name: in.Name, Version: in.Version, Message: in.Message,
		LastSeen: ago(in.LastSeenAt), LastSync: ago(in.LastSyncAt), SyncPending: in.SyncRequested,
		Created: in.CreatedAt.Format("2006-01-02"), Stats: []statItem{},
	}
	switch {
	case in.LastSeenAt == nil:
		v.Status, v.StatusLabel = "never", "Never connected"
	case in.State == "stopped":
		v.Status, v.StatusLabel = "offline", "Stopped"
	case !in.online():
		v.Status, v.StatusLabel, v.PillClass = "offline", "Offline", "warn"
	case in.State == "error":
		v.Status, v.StatusLabel, v.PillClass = "error", "Error", "off"
	default:
		state := in.State
		if state == "" {
			state = "connected"
		}
		v.Status, v.StatusLabel, v.PillClass = "online", strings.ToUpper(state[:1])+state[1:], "on"
	}

	if in.LastSeenAt == nil {
		v.Details = "Added " + v.Created + ", waiting for its first connection"
	} else {
		parts := []string{"Seen " + v.LastSeen, "last sync " + v.LastSync}
		if in.Version != "" {
			parts = append([]string{in.Version}, parts...)
		}
		v.Details = strings.Join(parts, " · ")
	}

	v.Stats = orderedStats(in.Stats)
	return v
}

// orderedStats reads the stats object in the order the integration sent it
func orderedStats(raw string) []statItem {
	items := []statItem{}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return items
	}
	seen := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			break
		}
		key, _ := t.(string)
		var value any
		if err := dec.Decode(&value); err != nil {
			break
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		text := "-"
		if value != nil {
			text = fmt.Sprint(value)
		}
		items = append(items, statItem{strings.ReplaceAll(key, "_", " "), text})
	}
	return items
}

type integrationsPage struct {
	Integrations []integrationView
	NewKey       string
	NewKeyFor    string
	Flash        flash
}

func (i *Integrations) render(w http.ResponseWriter, status int, page integrationsPage) {
	list, err := i.all()
	if err != nil {
		log.Error("could not read the integrations", "err", err)
		http.Error(w, "could not read the integrations", http.StatusInternalServerError)
		return
	}
	for _, in := range list {
		page.Integrations = append(page.Integrations, in.view())
	}
	render(w, status, "integrations", page)
}

// Page shows the Integrations tab
func (i *Integrations) Page(w http.ResponseWriter, r *http.Request) {
	i.render(w, http.StatusOK, integrationsPage{Flash: flashFrom(r)})
}

// State is the live data of the tab, for its periodic refresh
func (i *Integrations) State(w http.ResponseWriter, r *http.Request) {
	list, err := i.all()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not read the integrations")
		return
	}
	views := []integrationView{}
	for _, in := range list {
		views = append(views, in.view())
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, views)
}

func checkIntegrationName(name string) (string, error) {
	name = strings.TrimSpace(name)
	switch {
	case name == "":
		return "", errors.New("Give the integration a name.")
	case utf8.RuneCountInString(name) > maxIntegrationName:
		return "", fmt.Errorf("The name is too long: %d characters at most.", maxIntegrationName)
	case strings.IndexFunc(name, unicode.IsControl) >= 0:
		return "", errors.New("The name contains control characters.")
	}
	return name, nil
}

// Create adds an integration and shows its key once
func (i *Integrations) Create(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	name, err := checkIntegrationName(r.PostFormValue("name"))
	if err != nil {
		i.render(w, http.StatusBadRequest, integrationsPage{Flash: flash{err.Error(), true}})
		return
	}
	var taken int64
	i.db.Model(&integration{}).Where("LOWER(name) = ?", strings.ToLower(name)).Count(&taken)
	if taken > 0 {
		i.render(w, http.StatusConflict, integrationsPage{Flash: flash{"An integration with this name already exists.", true}})
		return
	}

	key, keyID, err := i.auth.createKey(scopeIntegration, name)
	if err == nil {
		err = i.db.Create(&integration{Name: name, KeyID: keyID}).Error
		if err != nil {
			i.auth.deleteKey(keyID)
		}
	}
	if err != nil {
		log.Error("could not create the integration", "err", err)
		i.render(w, http.StatusInternalServerError, integrationsPage{Flash: flash{"Could not create the integration.", true}})
		return
	}
	log.Info("integration created", "integration", name)
	i.activity.add("info", "integration:"+name, "Integration created.")
	i.render(w, http.StatusOK, integrationsPage{NewKey: key, NewKeyFor: name,
		Flash: flash{Msg: "Integration created. Copy its key now, it will not be shown again."}})
}

// fromURL finds the integration named by the {id} of the path
func (i *Integrations) fromURL(w http.ResponseWriter, r *http.Request) *integration {
	id, err := strconv.ParseUint(chi.URLParam(r, "id"), 10, 64)
	var in *integration
	if err == nil {
		in, err = i.find(uint(id))
	}
	if err != nil || in == nil {
		http.Error(w, "unknown integration", http.StatusNotFound)
		return nil
	}
	return in
}

// Sync asks the integration to sync now
func (i *Integrations) Sync(w http.ResponseWriter, r *http.Request) {
	in := i.fromURL(w, r)
	if in == nil {
		return
	}
	if err := withRetry(func() error {
		return i.db.Model(&integration{}).Where("id = ?", in.ID).Update("sync_requested", true).Error
	}); err != nil {
		http.Error(w, "could not request the sync", http.StatusInternalServerError)
		return
	}
	i.signal(in.ID)
	log.Info("integration sync requested", "integration", in.Name)
	i.activity.add("info", in.source(), "Sync now requested.")
	if in.online() {
		redirectDone(w, r, "/settings/integrations", "sync-requested", "")
	} else {
		redirectDone(w, r, "/settings/integrations", "sync-requested-offline", "")
	}
}

// RegenerateKey replaces the key of an integration and shows the new one once
func (i *Integrations) RegenerateKey(w http.ResponseWriter, r *http.Request) {
	in := i.fromURL(w, r)
	if in == nil {
		return
	}
	key, keyID, err := i.auth.createKey(scopeIntegration, in.Name)
	if err == nil {
		err = i.db.Model(&integration{}).Where("id = ?", in.ID).Update("key_id", keyID).Error
	}
	if err != nil {
		log.Error("could not replace the integration key", "err", err)
		i.render(w, http.StatusInternalServerError, integrationsPage{Flash: flash{"Could not create a new key.", true}})
		return
	}
	i.auth.deleteKey(in.KeyID)
	i.signal(in.ID) // its waiting long poll ends, the next request is refused
	log.Info("integration key replaced", "integration", in.Name)
	i.activity.add("warn", in.source(), "Key replaced, the old one no longer works.")
	i.render(w, http.StatusOK, integrationsPage{NewKey: key, NewKeyFor: in.Name,
		Flash: flash{Msg: "New key created, the old one no longer works. Copy it now, it will not be shown again."}})
}

// Delete removes an integration and its key; the results it brought stay
func (i *Integrations) Delete(w http.ResponseWriter, r *http.Request) {
	in := i.fromURL(w, r)
	if in == nil {
		return
	}
	if err := i.db.Delete(&integration{}, in.ID).Error; err != nil {
		http.Error(w, "could not delete the integration", http.StatusInternalServerError)
		return
	}
	i.auth.deleteKey(in.KeyID)
	i.signal(in.ID)
	log.Info("integration deleted", "integration", in.Name)
	i.activity.add("warn", in.source(), "Integration deleted.")
	redirectDone(w, r, "/settings/integrations", "integration-deleted", "")
}
