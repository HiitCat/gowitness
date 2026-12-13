package web

import (
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/sensepost/gowitness/pkg/log"
)

// Activity is the journal of what the server does: scans queued, started,
// finished or cancelled, integration syncs and their errors. It lives in
// memory and starts again at each server start. The Activity tab shows it
// next to the scans in progress and the state of the integrations.

const (
	maxActivityEvents = 1000
	shownEvents       = 300
	shownDoneScans    = 30
)

type activityEvent struct {
	Time    time.Time `json:"time"`
	Level   string    `json:"level"`  // info, warn or error
	Source  string    `json:"source"` // server, mcp, integration:<name>
	Message string    `json:"message"`
}

// Activity is safe for concurrent use
type Activity struct {
	mu      sync.Mutex
	events  []activityEvent // oldest first
	started time.Time
}

// NewActivity starts an empty journal
func NewActivity() *Activity {
	return &Activity{started: time.Now()}
}

// add records an event, unless it repeats the last event of the same source
func (a *Activity) add(level, source, format string, args ...any) {
	e := activityEvent{Time: time.Now(), Level: level, Source: source, Message: fmt.Sprintf(format, args...)}
	a.mu.Lock()
	defer a.mu.Unlock()
	for i := len(a.events) - 1; i >= 0; i-- {
		if a.events[i].Source == source {
			if a.events[i].Message == e.Message && a.events[i].Level == e.Level {
				return
			}
			break
		}
	}
	a.events = append(a.events, e)
	if len(a.events) > maxActivityEvents {
		a.events = append([]activityEvent(nil), a.events[len(a.events)-maxActivityEvents:]...)
	}
}

// recent returns the latest events, newest first
func (a *Activity) recent(n int) []activityEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]activityEvent, 0, min(n, len(a.events)))
	for i := len(a.events) - 1; i >= 0 && len(out) < n; i-- {
		out = append(out, a.events[i])
	}
	return out
}

// short is a human duration: 45 s, 12 min, 1 h 05
func short(d time.Duration) string {
	d = d.Round(time.Second)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d s", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%d min", int(d.Minutes()))
	}
	return fmt.Sprintf("%d h %02d", int(d.Hours()), int(d.Minutes())%60)
}

// ---- the Activity tab

// ActivityPage serves the Activity tab
type ActivityPage struct {
	activity     *Activity
	scanner      *Scanner
	integrations *Integrations
}

// NewActivityPage returns the handlers of the Activity tab
func NewActivityPage(a *Activity, s *Scanner, i *Integrations) *ActivityPage {
	return &ActivityPage{activity: a, scanner: s, integrations: i}
}

// Page shows the tab; its content comes from State
func (p *ActivityPage) Page(w http.ResponseWriter, r *http.Request) {
	render(w, http.StatusOK, "activity", struct{ Flash flash }{flashFrom(r)})
}

type activityState struct {
	Now          time.Time         `json:"now"`
	Since        time.Time         `json:"since"`
	Running      int               `json:"running"`
	Queued       int               `json:"queued"`
	URLsLeft     int               `json:"urls_left"`
	Online       int               `json:"integrations_online"`
	Scans        []scanView        `json:"scans"` // queued and running first, then the last done
	Integrations []integrationView `json:"integrations"`
	Events       []activityEvent   `json:"events"`
	Limits       map[string]int    `json:"limits"`
}

// State is the live data of the tab, refreshed by the page every few seconds
func (p *ActivityPage) State(w http.ResponseWriter, r *http.Request) {
	st := activityState{
		Now: time.Now(), Since: p.activity.started, Scans: []scanView{}, Integrations: []integrationView{},
		Events: p.activity.recent(shownEvents),
		Limits: map[string]int{"scans_running_at_once": maxRunningScans, "scans_waiting": maxQueuedScans},
	}
	var active, done []scanView
	for _, j := range p.scanner.Jobs() {
		v := j.view(false)
		switch v.Status {
		case "running":
			st.Running++
			st.URLsLeft += v.Targets - v.Progress
			active = append(active, v)
		case "queued":
			st.Queued++
			st.URLsLeft += v.Targets
			active = append(active, v)
		default:
			if len(done) < shownDoneScans {
				done = append(done, v)
			}
		}
	}
	// running before waiting, the oldest waiting first: the order they run in
	for i := len(active) - 1; i >= 0; i-- {
		if active[i].Status == "running" {
			st.Scans = append(st.Scans, active[i])
		}
	}
	for i := len(active) - 1; i >= 0; i-- {
		if active[i].Status == "queued" {
			st.Scans = append(st.Scans, active[i])
		}
	}
	st.Scans = append(st.Scans, done...)

	list, err := p.integrations.all()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not read the integrations")
		return
	}
	for _, in := range list {
		v := in.view()
		if v.Status == "online" || v.Status == "error" {
			st.Online++
		}
		st.Integrations = append(st.Integrations, v)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, st)
}

// Cancel stops a waiting or running scan
func (p *ActivityPage) Cancel(w http.ResponseWriter, r *http.Request) {
	err := p.scanner.Cancel(chi.URLParam(r, "id"))
	switch {
	case errors.Is(err, errUnknownScan):
		http.Error(w, "unknown scan", http.StatusNotFound)
		return
	case err != nil:
		redirectDone(w, r, "/settings/activity", "scan-already-done", "")
		return
	}
	log.Info("scan cancelled from the Activity tab", "scan", chi.URLParam(r, "id"))
	redirectDone(w, r, "/settings/activity", "scan-cancelled", "")
}
