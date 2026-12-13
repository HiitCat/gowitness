package web

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/sensepost/gowitness/internal/islazy"
	"github.com/sensepost/gowitness/pkg/log"
	"github.com/sensepost/gowitness/pkg/models"
	"github.com/sensepost/gowitness/pkg/readers"
	"github.com/sensepost/gowitness/pkg/runner"
	driver "github.com/sensepost/gowitness/pkg/runner/drivers"
	"github.com/sensepost/gowitness/pkg/writers"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

// Scanner runs the scans started from the MCP server and from integrations.
// Targets come from URLs, CIDRs, nmap or Nessus exports. Scans wait in a queue
// and at most maxRunningScans run at once, each with its own Chrome. Every
// stored result can carry a label, and every attempted URL is recorded, so
// that integrations only send what is new, unreachable targets included.

const (
	maxScanTargets  = 4096
	maxScanThreads  = 20
	maxCIDRBits     = 16  // largest network: a /16 in IPv4
	maxRunningScans = 2   // scans running at once, the others wait
	maxQueuedScans  = 20  // scans waiting at most
	maxScanJobs     = 100 // scans kept in memory for status queries
	maxLabelLength  = 128
)

// default nmap service names treated as web services
var nmapWebServices = []string{"http", "https", "http-proxy", "http-alt", "https-alt", "http-mgmt", "ssl/http", "ssl/https"}

var (
	errQueueFull   = fmt.Errorf("%d scans are already waiting: try again when some are done", maxQueuedScans)
	errUnknownScan = errors.New("unknown scan")
	errScanDone    = errors.New("the scan is already done")
)

// ---- database models

// scanTarget records the last attempt to capture a URL (table scan_targets).
// gowitness stores no result for an unreachable target: without this record,
// an integration would send it again on every sync.
type scanTarget struct {
	ID            uint   `gorm:"primaryKey"`
	URLHash       string `gorm:"uniqueIndex;size:64"` // SHA-256 of urlKey(URL)
	URL           string
	Source        string `gorm:"size:96"`
	Attempts      int
	LastAttemptAt time.Time `gorm:"index"` // when the last scan of the URL was queued
	ResultID      uint      // result of the last attempt, 0 while it runs or if the target did not answer
}

func (scanTarget) TableName() string { return "scan_targets" }

// resultLabel tags a result with the label of the scan that stored it (table result_labels)
type resultLabel struct {
	ID       uint   `gorm:"primaryKey"`
	ResultID uint   `gorm:"uniqueIndex:idx_result_label"`
	Label    string `gorm:"size:128;uniqueIndex:idx_result_label;index"`
}

func (resultLabel) TableName() string { return "result_labels" }

// ---- browser options

type scanOptions struct {
	WindowX   int      `json:"window_x"`
	WindowY   int      `json:"window_y"`
	UserAgent string   `json:"user_agent"`
	Headers   []string `json:"headers"`
	Proxy     string   `json:"proxy"`
	Timeout   int      `json:"timeout"`
	Delay     int      `json:"delay"`
	Format    string   `json:"format"`
	FullPage  bool     `json:"full_page"`
	Threads   int      `json:"threads"`
}

func (o *scanOptions) runnerOptions(screenshotPath string) (*runner.Options, error) {
	opts := runner.NewDefaultOptions()
	opts.Scan.ScreenshotPath = screenshotPath
	if o == nil {
		return opts, nil
	}
	if o.WindowX > 0 {
		opts.Chrome.WindowX = o.WindowX
	}
	if o.WindowY > 0 {
		opts.Chrome.WindowY = o.WindowY
	}
	if o.UserAgent != "" {
		opts.Chrome.UserAgent = o.UserAgent
	}
	for _, h := range o.Headers {
		if !strings.Contains(h, ":") {
			return nil, fmt.Errorf("invalid header %q: use \"Name: value\"", h)
		}
	}
	opts.Chrome.Headers = o.Headers
	if o.Proxy != "" {
		u, err := url.Parse(o.Proxy)
		if err != nil || u.Host == "" || !slices.Contains([]string{"http", "https", "socks4", "socks5"}, u.Scheme) {
			return nil, fmt.Errorf("invalid proxy %q: use http://, https://, socks4:// or socks5://host:port", o.Proxy)
		}
		opts.Chrome.Proxy = o.Proxy
	}
	if o.Timeout > 0 {
		opts.Scan.Timeout = o.Timeout
	}
	if o.Delay > 0 {
		opts.Scan.Delay = o.Delay
	}
	switch o.Format {
	case "":
	case "jpeg", "png":
		opts.Scan.ScreenshotFormat = o.Format
	default:
		return nil, fmt.Errorf("invalid format %q: jpeg or png", o.Format)
	}
	opts.Scan.ScreenshotFullPage = o.FullPage
	if o.Threads > 0 {
		opts.Scan.Threads = min(o.Threads, maxScanThreads)
	}
	return opts, nil
}

// ---- targets

type scanSources struct {
	URLs         []string `json:"urls"`
	CIDRs        []string `json:"cidrs"`
	Ports        []int    `json:"ports"`
	NmapXML      string   `json:"nmap_xml"`
	NmapAllPorts bool     `json:"nmap_all_ports"`
	NessusXML    string   `json:"nessus_xml"`
	Hostnames    bool     `json:"hostnames"`
}

// targets builds the URL list, without duplicates, and a short description of the sources
func (s scanSources) targets() ([]string, string, error) {
	var all, parts []string
	add := func(label string, urls []string) {
		if len(urls) > 0 {
			all = append(all, urls...)
			parts = append(parts, fmt.Sprintf("%d %s", len(urls), label))
		}
	}

	var invalid []string
	for _, u := range s.URLs {
		if checkURL(u) != nil {
			invalid = append(invalid, u)
		}
	}
	if len(invalid) > 0 {
		return nil, "", fmt.Errorf("invalid URLs, use full http:// or https:// URLs: %s", strings.Join(invalid, ", "))
	}
	add("URL(s)", s.URLs)

	cidrURLs, err := cidrTargets(s.CIDRs, s.Ports)
	if err != nil {
		return nil, "", err
	}
	add("URL(s) from CIDRs", cidrURLs)

	if s.NmapXML != "" {
		opts := &readers.NmapReaderOptions{OpenOnly: true, Hostnames: s.Hostnames}
		if !s.NmapAllPorts {
			opts.Services = nmapWebServices
		}
		urls, err := readExport(s.NmapXML, func(path string) readers.Reader {
			opts.Source = path
			return readers.NewNmapReader(opts)
		})
		if err != nil {
			return nil, "", fmt.Errorf("nmap_xml: %w", err)
		}
		add("URL(s) from nmap", urls)
	}

	if s.NessusXML != "" {
		urls, err := readExport(s.NessusXML, func(path string) readers.Reader {
			// same filters as `gowitness scan nessus`
			return readers.NewNessusReader(&readers.NessusReaderOptions{
				Source: path, Hostnames: s.Hostnames,
				Services: []string{"www", "http"}, PluginOutputs: []string{"web server"},
				PluginNames: []string{"Service Detection"},
			})
		})
		if err != nil {
			return nil, "", fmt.Errorf("nessus_xml: %w", err)
		}
		add("URL(s) from Nessus", urls)
	}

	if len(parts) == 0 {
		return nil, "", errors.New("nothing to scan: give urls, cidrs, nmap_xml or nessus_xml " +
			"(an nmap or Nessus export with no web service also gives nothing)")
	}

	seen := map[string]bool{}
	unique := all[:0]
	for _, u := range all {
		if key := urlKey(u); !seen[key] {
			seen[key] = true
			unique = append(unique, u)
		}
	}
	if len(unique) > maxScanTargets {
		return nil, "", fmt.Errorf("%d URLs to scan, the limit is %d per scan: split the scan", len(unique), maxScanTargets)
	}
	return unique, strings.Join(parts, ", "), nil
}

// urlKey is the identity of a URL: http://Host, http://host/ and
// http://host:80 are the same page.
func urlKey(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return raw
	}
	u.Scheme, u.Host = strings.ToLower(u.Scheme), strings.ToLower(u.Host)
	if port := u.Port(); (u.Scheme == "http" && port == "80") || (u.Scheme == "https" && port == "443") {
		u.Host = strings.TrimSuffix(u.Host, ":"+port)
	}
	if u.Path == "" {
		u.Path = "/"
	}
	u.Fragment = ""
	return u.String()
}

func urlHash(raw string) string {
	sum := sha256.Sum256([]byte(urlKey(raw)))
	return hex.EncodeToString(sum[:])
}

// urlSpellings lists the ways a URL may have been stored in the results:
// with or without the trailing slash, with or without the default port
func urlSpellings(raw string) []string {
	key := urlKey(raw)
	u, err := url.Parse(key)
	if err != nil || u.Host == "" {
		return []string{raw}
	}
	hosts := []string{u.Host}
	if u.Port() == "" {
		def := map[string]string{"http": "80", "https": "443"}[u.Scheme]
		if def != "" {
			hosts = append(hosts, net.JoinHostPort(strings.Trim(u.Host, "[]"), def))
		}
	}
	out := []string{raw}
	for _, h := range hosts {
		v := *u
		v.Host = h
		s := v.String()
		out = append(out, s)
		if v.Path == "/" && v.RawQuery == "" {
			out = append(out, strings.TrimSuffix(s, "/"))
		}
	}
	return out
}

// cidrTargets: port 80 is tried in http, 443 in https, other ports in both
func cidrTargets(cidrs []string, ports []int) ([]string, error) {
	if len(cidrs) == 0 {
		return nil, nil
	}
	if len(ports) == 0 {
		ports = []int{80, 443}
	}
	for _, p := range ports {
		if p < 1 || p > 65535 {
			return nil, fmt.Errorf("invalid port %d", p)
		}
	}
	ports = islazy.UniqueIntSlice(ports)

	var urls []string
	for _, cidr := range cidrs {
		cidr = strings.TrimSpace(cidr)
		if !strings.Contains(cidr, "/") {
			if ip := net.ParseIP(cidr); ip != nil && ip.To4() == nil {
				cidr += "/128"
			} else {
				cidr += "/32"
			}
		}
		_, network, err := net.ParseCIDR(cidr)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q", cidr)
		}
		ones, bits := network.Mask.Size()
		if bits-ones > maxCIDRBits {
			return nil, fmt.Errorf("CIDR %s is too large: /%d at most", cidr, bits-maxCIDRBits)
		}
		ips, err := islazy.IpsInCIDR(cidr)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", cidr, err)
		}
		if len(ips)*len(ports) > maxScanTargets*2 {
			return nil, fmt.Errorf("CIDR %s with %d port(s) gives too many URLs, the limit is %d per scan", cidr, len(ports), maxScanTargets)
		}
		for _, ip := range ips {
			host := ip
			if strings.Contains(ip, ":") {
				host = "[" + ip + "]"
			}
			for _, p := range ports {
				hostPort := host + ":" + strconv.Itoa(p)
				switch p {
				case 80:
					urls = append(urls, "http://"+hostPort)
				case 443:
					urls = append(urls, "https://"+hostPort)
				default:
					urls = append(urls, "http://"+hostPort, "https://"+hostPort)
				}
			}
		}
	}
	return urls, nil
}

// readExport runs a gowitness file reader on the export content
func readExport(content string, newReader func(path string) readers.Reader) ([]string, error) {
	file, err := os.CreateTemp("", "gowitness-scan-*.xml")
	if err != nil {
		return nil, err
	}
	defer os.Remove(file.Name())
	if _, err := file.WriteString(content); err != nil {
		file.Close()
		return nil, err
	}
	file.Close()

	ch := make(chan string)
	done := make(chan error, 1)
	go func() { done <- newReader(file.Name()).Read(ch) }() // Read closes ch
	var urls []string
	for u := range ch {
		urls = append(urls, u)
	}
	if err := <-done; err != nil {
		return nil, fmt.Errorf("could not parse the export: %w", err)
	}
	return urls, nil
}

// checkLabel validates an optional scan label
func checkLabel(label string) (string, error) {
	label = strings.TrimSpace(label)
	if len(label) > maxLabelLength {
		return "", fmt.Errorf("label is too long: %d characters at most", maxLabelLength)
	}
	if strings.IndexFunc(label, unicode.IsControl) >= 0 {
		return "", errors.New("label contains control characters")
	}
	return label, nil
}

// ---- the scanner

// Scanner owns the scan queue, shared by the MCP server and the integrations
type Scanner struct {
	db             *gorm.DB
	dbURI          string
	screenshotPath string
	slots          chan struct{} // one per running scan
	activity       *Activity

	dbwOnce sync.Once // database writer shared by the scans
	dbw     *writers.DbWriter
	dbwErr  error

	mu   sync.Mutex
	jobs []*scanJob // recent scans, oldest first
}

// NewScanner prepares the tables of the scanner
func NewScanner(db *gorm.DB, dbURI, screenshotPath string, activity *Activity) (*Scanner, error) {
	if err := db.AutoMigrate(&scanTarget{}, &resultLabel{}); err != nil {
		return nil, err
	}
	return &Scanner{
		db: db, dbURI: dbURI, screenshotPath: screenshotPath, activity: activity,
		slots: make(chan struct{}, maxRunningScans),
	}, nil
}

type scanJob struct {
	mu       sync.Mutex
	ID       string
	Source   string // who started it: "mcp", "integration:<name>"
	Label    string
	Sources  string
	Targets  int
	Queued   time.Time
	Started  time.Time
	Finished time.Time
	Stored   []uint

	Dispatched int           // targets handed to Chrome so far
	Cancelled  bool          // stopped before its end
	Failure    string        // why the scan could not run
	cancel     chan struct{} // closed to stop the scan
}

type scanView struct {
	ScanID      string `json:"scan_id"`
	Status      string `json:"status"` // queued, running or done
	Source      string `json:"source"`
	Label       string `json:"label,omitempty"`
	Sources     string `json:"sources"`
	Targets     int    `json:"targets"`
	Stored      int    `json:"results_stored"`
	QueuedAt    string `json:"queued_at"`
	StartedAt   string `json:"started_at,omitempty"`
	FinishedAt  string `json:"finished_at,omitempty"`
	DurationSec int    `json:"duration_seconds"`
	Progress    int    `json:"progress"` // targets handed to the browser so far
	Cancelled   bool   `json:"cancelled,omitempty"`
	Error       string `json:"error,omitempty"`
	ResultIDs   []uint `json:"result_ids,omitempty"`
}

func (j *scanJob) view(withIDs bool) scanView {
	j.mu.Lock()
	defer j.mu.Unlock()
	v := scanView{
		ScanID: j.ID, Status: "queued", Source: j.Source, Label: j.Label, Sources: j.Sources,
		Targets: j.Targets, Stored: len(j.Stored), QueuedAt: j.Queued.Format(time.RFC3339),
		Progress: j.Dispatched, Cancelled: j.Cancelled, Error: j.Failure,
	}
	if !j.Finished.IsZero() && j.Started.IsZero() { // cancelled while waiting
		v.Status, v.FinishedAt = "done", j.Finished.Format(time.RFC3339)
	}
	if !j.Started.IsZero() {
		end := time.Now()
		v.Status, v.StartedAt = "running", j.Started.Format(time.RFC3339)
		if !j.Finished.IsZero() {
			v.Status, v.FinishedAt, end = "done", j.Finished.Format(time.RFC3339), j.Finished
		}
		v.DurationSec = int(end.Sub(j.Started).Seconds())
	}
	if withIDs {
		v.ResultIDs = append([]uint{}, j.Stored[:min(len(j.Stored), 500)]...)
	}
	return v
}

// Jobs returns the recent scans, newest first
func (s *Scanner) Jobs() []*scanJob {
	s.mu.Lock()
	defer s.mu.Unlock()
	jobs := make([]*scanJob, 0, len(s.jobs))
	for i := len(s.jobs) - 1; i >= 0; i-- {
		jobs = append(jobs, s.jobs[i])
	}
	return jobs
}

// Job finds a recent scan by id
func (s *Scanner) Job(id string) *scanJob {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, j := range s.jobs {
		if j.ID == id {
			return j
		}
	}
	return nil
}

// Active counts the queued and running scans
func (s *Scanner) Active() (queued, running int) {
	for _, j := range s.Jobs() {
		switch j.view(false).Status {
		case "queued":
			queued++
		case "running":
			running++
		}
	}
	return queued, running
}

// labelCount is the number of results stored with a label
type labelCount struct {
	Label   string `json:"label"`
	Results int64  `json:"results"`
}

// Labels lists the labels with their number of results, largest first
func (s *Scanner) Labels(limit int) ([]labelCount, error) {
	var out []labelCount
	err := s.db.Model(&resultLabel{}).Select("label, count(*) AS results").
		Group("label").Order("results DESC").Limit(limit).Scan(&out).Error
	return out, err
}

// LabelsOf returns the labels of these results, by result id
func (s *Scanner) LabelsOf(ids []uint) (map[uint][]string, error) {
	out := map[uint][]string{}
	for chunk := range slices.Chunk(ids, 400) {
		var rows []resultLabel
		if err := s.db.Where("result_id IN ?", chunk).Order("label").Find(&rows).Error; err != nil {
			return nil, err
		}
		for _, r := range rows {
			out[r.ResultID] = append(out[r.ResultID], r.Label)
		}
	}
	return out, nil
}

func (s *Scanner) dbWriter() (*writers.DbWriter, error) {
	s.dbwOnce.Do(func() { s.dbw, s.dbwErr = writers.NewDbWriter(s.dbURI, false) })
	return s.dbw, s.dbwErr
}

// withRetry runs a small write again when SQLite reports a lock: the scans
// write results on another connection at the same time.
func withRetry(write func() error) error {
	var err error
	for attempt := range 6 {
		if err = write(); err == nil {
			return nil
		}
		msg := strings.ToLower(err.Error())
		if !strings.Contains(msg, "locked") && !strings.Contains(msg, "busy") {
			return err
		}
		time.Sleep(time.Duration(25<<attempt) * time.Millisecond)
	}
	return err
}

// recordAttempts notes that the targets are queued for a capture
func (s *Scanner) recordAttempts(targets []string, source string) {
	now := time.Now()
	rows := make([]scanTarget, 0, len(targets))
	for _, t := range targets {
		rows = append(rows, scanTarget{URLHash: urlHash(t), URL: t, Source: source, Attempts: 1, LastAttemptAt: now})
	}
	upsert := clause.OnConflict{
		Columns: []clause.Column{{Name: "url_hash"}},
		DoUpdates: append(clause.AssignmentColumns([]string{"url", "source", "last_attempt_at", "result_id"}),
			clause.Assignment{Column: clause.Column{Name: "attempts"}, Value: gorm.Expr("scan_targets.attempts + 1")}),
	}
	err := withRetry(func() error {
		return s.db.Clauses(upsert).CreateInBatches(rows, 200).Error
	})
	if err != nil {
		log.Warn("could not record the scan targets", "err", err)
	}
}

// recordResult links a stored result to its label and to its target
func (s *Scanner) recordResult(r *models.Result, label string) {
	if r.ID == 0 {
		return
	}
	err := withRetry(func() error {
		return s.db.Model(&scanTarget{}).Where("url_hash = ?", urlHash(r.URL)).Update("result_id", r.ID).Error
	})
	if err != nil {
		log.Warn("could not link a result to its target", "result", r.ID, "err", err)
	}
	if label == "" {
		return
	}
	err = withRetry(func() error {
		return s.db.Clauses(clause.OnConflict{DoNothing: true}).Create(&resultLabel{ResultID: r.ID, Label: label}).Error
	})
	if err != nil {
		log.Warn("could not label a result", "result", r.ID, "err", err)
	}
}

// jobWriter records the stored results of a scan; it runs after the DB writer,
// which sets the result id
type jobWriter struct {
	scanner *Scanner
	job     *scanJob
}

func (w jobWriter) Write(r *models.Result) error {
	w.job.mu.Lock()
	w.job.Stored = append(w.job.Stored, r.ID)
	w.job.mu.Unlock()
	w.scanner.recordResult(r, w.job.Label)
	return nil
}

// captureWriter keeps the results of a single capture
type captureWriter struct {
	mu      sync.Mutex
	results []*models.Result
}

func (w *captureWriter) Write(r *models.Result) error {
	w.mu.Lock()
	w.results = append(w.results, r)
	w.mu.Unlock()
	return nil
}

// run feeds the targets to a new runner and blocks until the scan ends.
// Closing cancel stops feeding: the pages already open finish. dispatched,
// if set, is called with the number of targets handed out so far.
func run(opts *runner.Options, targets []string, outputs []writers.Writer, cancel <-chan struct{}, dispatched func(int)) error {
	logger := slog.New(log.Logger)
	drv, err := driver.NewChromedp(logger, *opts)
	if err != nil {
		return fmt.Errorf("could not start Chrome: %w", err)
	}
	r, err := runner.NewRunner(logger, drv, *opts, outputs)
	if err != nil {
		drv.Close()
		return fmt.Errorf("could not start the scan: %w", err)
	}
	go func() {
		defer close(r.Targets)
		for i, t := range targets {
			select {
			case r.Targets <- t:
				if dispatched != nil {
					dispatched(i + 1)
				}
			case <-cancel:
				return
			}
		}
	}()
	r.Run()
	r.Close()
	return nil
}

// Start queues a scan and returns its job. source says who started it.
func (s *Scanner) Start(targets []string, sources string, o *scanOptions, source, label string) (*scanJob, error) {
	label, err := checkLabel(label)
	if err != nil {
		return nil, err
	}
	opts, err := o.runnerOptions(s.screenshotPath)
	if err != nil {
		return nil, err
	}
	db, err := s.dbWriter()
	if err != nil {
		return nil, fmt.Errorf("could not open the database writer: %w", err)
	}

	job := &scanJob{
		ID: randomHex(4), Source: source, Label: label, Sources: sources,
		Targets: len(targets), Queued: time.Now(), cancel: make(chan struct{}),
	}
	s.mu.Lock()
	queued := 0
	for _, j := range s.jobs {
		if j.view(false).Status == "queued" {
			queued++
		}
	}
	if queued >= maxQueuedScans {
		s.mu.Unlock()
		return nil, errQueueFull
	}
	s.jobs = append(s.jobs, job)
	// forget the oldest finished scans, never a waiting or running one
	for len(s.jobs) > maxScanJobs {
		i := slices.IndexFunc(s.jobs, func(j *scanJob) bool { return j.view(false).Status == "done" })
		if i < 0 {
			break
		}
		s.jobs = slices.Delete(s.jobs, i, i+1)
	}
	s.mu.Unlock()

	// recorded now, so that the targets of a waiting scan are not sent again
	s.recordAttempts(targets, source)
	s.activity.add("info", source, "Scan %s queued: %d URL(s)%s.", job.ID, len(targets), labelled(label))

	go func() {
		select {
		case s.slots <- struct{}{}: // a free slot
		case <-job.cancel:
			job.mu.Lock()
			job.Finished = time.Now()
			job.mu.Unlock()
			s.forgetAttempts(targets)
			s.activity.add("warn", source, "Scan %s cancelled before it started.", job.ID)
			return
		}
		defer func() { <-s.slots }()

		job.mu.Lock()
		job.Started = time.Now()
		job.mu.Unlock()
		log.Info("scan started", "scan", job.ID, "source", source, "label", label, "targets", len(targets))
		s.activity.add("info", source, "Scan %s started: %d URL(s)%s.", job.ID, len(targets), labelled(label))

		err := run(opts, targets, []writers.Writer{db, jobWriter{s, job}}, job.cancel, func(n int) {
			job.mu.Lock()
			job.Dispatched = n
			job.mu.Unlock()
		})
		job.mu.Lock()
		job.Finished = time.Now()
		stored, dispatched, cancelled := len(job.Stored), job.Dispatched, job.Cancelled
		took := short(job.Finished.Sub(job.Started))
		if err != nil {
			job.Failure = err.Error()
		}
		job.mu.Unlock()

		switch {
		case err != nil:
			log.Error("scan failed", "scan", job.ID, "err", err)
			s.forgetAttempts(targets)
			s.activity.add("error", source, "Scan %s failed: %v.", job.ID, err)
		case cancelled:
			log.Info("scan cancelled", "scan", job.ID, "source", source, "dispatched", dispatched, "stored", stored)
			s.forgetAttempts(targets[dispatched:])
			s.activity.add("warn", source, "Scan %s cancelled after %d of %d URL(s), %d stored, in %s.",
				job.ID, dispatched, len(targets), stored, took)
		default:
			log.Info("scan finished", "scan", job.ID, "source", source, "targets", len(targets), "stored", stored)
			s.activity.add("info", source, "Scan %s done: %d of %d URL(s) answered and stored, in %s.",
				job.ID, stored, len(targets), took)
		}
	}()
	return job, nil
}

func labelled(label string) string {
	if label == "" {
		return ""
	}
	return ", label " + label
}

// Cancel stops a scan: a waiting one never starts, a running one stops
// handing out URLs and ends once its open pages are done
func (s *Scanner) Cancel(id string) error {
	j := s.Job(id)
	if j == nil {
		return errUnknownScan
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	switch {
	case !j.Finished.IsZero():
		return errScanDone
	case !j.Cancelled:
		j.Cancelled = true
		close(j.cancel)
	}
	return nil
}

// forgetAttempts drops the attempts of targets that were never captured, so
// that a cancelled or failed scan does not hide them from the integrations
func (s *Scanner) forgetAttempts(targets []string) {
	hashes := make([]string, len(targets))
	for i, t := range targets {
		hashes[i] = urlHash(t)
	}
	for chunk := range slices.Chunk(hashes, 400) {
		err := withRetry(func() error {
			return s.db.Where("url_hash IN ? AND result_id = 0", chunk).Delete(&scanTarget{}).Error
		})
		if err != nil {
			log.Warn("could not forget scan targets", "err", err)
			return
		}
	}
}

// Capture screenshots one URL and waits for it. With save, the result is
// stored like a scan result; without, nothing is written.
func (s *Scanner) Capture(target string, o *scanOptions, save bool, source, label string) (*models.Result, error) {
	label, err := checkLabel(label)
	if err != nil {
		return nil, err
	}
	opts, err := o.runnerOptions(s.screenshotPath)
	if err != nil {
		return nil, err
	}
	opts.Scan.Threads = 1

	out := &captureWriter{}
	outputs := []writers.Writer{out}
	if save {
		db, err := s.dbWriter()
		if err != nil {
			return nil, fmt.Errorf("could not open the database writer: %w", err)
		}
		outputs = []writers.Writer{db, out} // the DB writer sets the result id first
		s.recordAttempts([]string{target}, source)
	} else {
		opts.Scan.ScreenshotToWriter = true
		opts.Scan.ScreenshotSkipSave = true
	}

	if err := run(opts, []string{target}, outputs, nil, nil); err != nil {
		return nil, err
	}
	if len(out.results) == 0 {
		return nil, errors.New("no response: the host is unreachable from the gowitness server, the page timed out, " +
			"or Chrome is not installed (see the server logs)")
	}
	r := out.results[0]
	if save {
		s.recordResult(r, label)
	}
	return r, nil
}

// FilterNew returns the URLs that are not known yet, and the invalid ones.
// A URL is known when a stored result has it (newer than rescanAfter, when
// set), or when its last scan was queued less than retryAfter ago and stored
// nothing: it is still running, or the target did not answer.
func (s *Scanner) FilterNew(urls []string, rescanAfter, retryAfter time.Duration) (fresh, invalid []string, known int, err error) {
	keys := map[string]string{} // key -> first spelling
	var order []string
	for _, u := range urls {
		if checkURL(u) != nil {
			invalid = append(invalid, u)
			continue
		}
		if k := urlKey(u); keys[k] == "" {
			keys[k] = u
			order = append(order, k)
		}
	}
	knownKeys := map[string]bool{}
	now := time.Now()

	// results stored under any spelling of the URL
	var spellings []string
	for _, k := range order {
		spellings = append(spellings, urlSpellings(keys[k])...)
	}
	for chunk := range slices.Chunk(spellings, 400) {
		q := s.db.Model(&models.Result{}).Where("url IN ?", chunk)
		if rescanAfter > 0 {
			q = q.Where("probed_at >= ?", now.Add(-rescanAfter))
		}
		var found []string
		if err := q.Distinct().Pluck("url", &found).Error; err != nil {
			return nil, nil, 0, err
		}
		for _, f := range found {
			knownKeys[urlKey(f)] = true
		}
	}

	// targets queued recently that stored nothing (yet)
	if retryAfter > 0 {
		hashes := map[string]string{}
		var list []string
		for _, k := range order {
			h := urlHash(k)
			hashes[h] = k
			list = append(list, h)
		}
		for chunk := range slices.Chunk(list, 400) {
			var found []string
			err := s.db.Model(&scanTarget{}).
				Where("url_hash IN ? AND result_id = 0 AND last_attempt_at >= ?", chunk, now.Add(-retryAfter)).
				Pluck("url_hash", &found).Error
			if err != nil {
				return nil, nil, 0, err
			}
			for _, h := range found {
				knownKeys[hashes[h]] = true
			}
		}
	}

	for _, k := range order {
		if knownKeys[k] {
			known++
		} else {
			fresh = append(fresh, keys[k])
		}
	}
	return fresh, invalid, known, nil
}
