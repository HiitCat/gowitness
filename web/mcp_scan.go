package web

import (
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

	"github.com/sensepost/gowitness/internal/islazy"
	"github.com/sensepost/gowitness/pkg/log"
	"github.com/sensepost/gowitness/pkg/models"
	"github.com/sensepost/gowitness/pkg/readers"
	"github.com/sensepost/gowitness/pkg/runner"
	driver "github.com/sensepost/gowitness/pkg/runner/drivers"
	"github.com/sensepost/gowitness/pkg/writers"
)

// Scans started from MCP: targets from URLs, CIDRs, nmap or Nessus exports,
// one runner per scan, and an in-memory list of scans for scan_status.

const (
	maxScanTargets = 4096
	maxScanThreads = 20
	maxCIDRBits    = 16 // largest network: a /16 in IPv4
	maxScanJobs    = 50 // scans kept for scan_status
)

// default nmap service names treated as web services
var nmapWebServices = []string{"http", "https", "http-proxy", "http-alt", "https-alt", "http-mgmt", "ssl/http", "ssl/https"}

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

// urlKey treats http://host, http://HOST and http://host/ as the same URL
func urlKey(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	u.Scheme, u.Host = strings.ToLower(u.Scheme), strings.ToLower(u.Host)
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String()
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
	file, err := os.CreateTemp("", "gowitness-mcp-*.xml")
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

// ---- running scans

type scanJob struct {
	mu       sync.Mutex
	ID       string
	Sources  string
	Targets  int
	Started  time.Time
	Finished time.Time
	Stored   []uint
}

// jobWriter records the ids of the stored results; it runs after the DB writer
type jobWriter struct{ job *scanJob }

func (w jobWriter) Write(r *models.Result) error {
	w.job.mu.Lock()
	w.job.Stored = append(w.job.Stored, r.ID)
	w.job.mu.Unlock()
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

func (m *MCP) dbWriter() (*writers.DbWriter, error) {
	m.dbwOnce.Do(func() { m.dbw, m.dbwErr = writers.NewDbWriter(m.dbURI, false) })
	return m.dbw, m.dbwErr
}

// run feeds the targets to a new runner and blocks until the scan ends
func run(opts *runner.Options, targets []string, outputs []writers.Writer) error {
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
		for _, t := range targets {
			r.Targets <- t
		}
		close(r.Targets)
	}()
	r.Run()
	r.Close()
	return nil
}

// startScan runs a scan in the background and returns its job
func (m *MCP) startScan(targets []string, sources string, o *scanOptions) (*scanJob, error) {
	opts, err := o.runnerOptions(m.screenshotPath)
	if err != nil {
		return nil, err
	}
	db, err := m.dbWriter()
	if err != nil {
		return nil, fmt.Errorf("could not open the database writer: %w", err)
	}

	job := &scanJob{ID: randomHex(4), Sources: sources, Targets: len(targets), Started: time.Now()}
	m.jobsMu.Lock()
	m.jobs = append(m.jobs, job)
	if len(m.jobs) > maxScanJobs {
		m.jobs = m.jobs[len(m.jobs)-maxScanJobs:]
	}
	m.jobsMu.Unlock()

	go func() {
		if err := run(opts, targets, []writers.Writer{db, jobWriter{job}}); err != nil {
			log.Error("MCP scan failed", "scan", job.ID, "err", err)
		}
		job.mu.Lock()
		job.Finished = time.Now()
		job.mu.Unlock()
		log.Info("MCP scan finished", "scan", job.ID, "targets", job.Targets, "stored", len(job.Stored))
	}()
	return job, nil
}

// capture screenshots one URL and waits for it. With save, the result is
// stored like a scan result; without, nothing is written.
func (m *MCP) capture(target string, o *scanOptions, save bool) (*models.Result, error) {
	opts, err := o.runnerOptions(m.screenshotPath)
	if err != nil {
		return nil, err
	}
	opts.Scan.Threads = 1

	out := &captureWriter{}
	outputs := []writers.Writer{out}
	if save {
		db, err := m.dbWriter()
		if err != nil {
			return nil, fmt.Errorf("could not open the database writer: %w", err)
		}
		outputs = []writers.Writer{db, out} // the DB writer sets the result id first
	} else {
		opts.Scan.ScreenshotToWriter = true
		opts.Scan.ScreenshotSkipSave = true
	}

	if err := run(opts, []string{target}, outputs); err != nil {
		return nil, err
	}
	if len(out.results) == 0 {
		return nil, errors.New("no response: the host is unreachable from the gowitness server, the page timed out, " +
			"or Chrome is not installed (see the server logs)")
	}
	return out.results[0], nil
}

type scanView struct {
	ScanID      string `json:"scan_id"`
	Status      string `json:"status"`
	Sources     string `json:"sources"`
	Targets     int    `json:"targets"`
	Stored      int    `json:"results_stored"`
	StartedAt   string `json:"started_at"`
	FinishedAt  string `json:"finished_at,omitempty"`
	DurationSec int    `json:"duration_seconds"`
	ResultIDs   []uint `json:"result_ids,omitempty"`
}

func (j *scanJob) view(withIDs bool) scanView {
	j.mu.Lock()
	defer j.mu.Unlock()
	v := scanView{
		ScanID: j.ID, Status: "running", Sources: j.Sources, Targets: j.Targets, Stored: len(j.Stored),
		StartedAt: j.Started.Format(time.RFC3339),
	}
	end := time.Now()
	if !j.Finished.IsZero() {
		v.Status, v.FinishedAt, end = "done", j.Finished.Format(time.RFC3339), j.Finished
	}
	v.DurationSec = int(end.Sub(j.Started).Seconds())
	if withIDs {
		v.ResultIDs = append([]uint{}, j.Stored[:min(len(j.Stored), 500)]...)
	}
	return v
}
