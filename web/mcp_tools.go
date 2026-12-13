package web

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/draw"
	"image/jpeg"
	_ "image/png" // decode PNG screenshots
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/nfnt/resize"
	"github.com/sensepost/gowitness/internal/version"
	"github.com/sensepost/gowitness/pkg/models"
	"gorm.io/gorm"
)

// limits that keep tool results usable by an LLM
const (
	defaultImageWidth = 1568 // a good size for vision models
	maxImageHeight    = 8000 // most vision APIs refuse larger images
	maxImageBytes     = 4 << 20
	maxListLimit      = 100
	maxSearchLimit    = 500
	maxLogEntries     = 500
)

type mcpContent struct {
	Type     string `json:"type"`
	Text     string `json:"text,omitempty"`
	Data     string `json:"data,omitempty"`
	MimeType string `json:"mimeType,omitempty"`
}

type mcpResult struct {
	Content []mcpContent `json:"content"`
	IsError bool         `json:"isError,omitempty"`
}

func textResult(text string) *mcpResult {
	return &mcpResult{Content: []mcpContent{{Type: "text", Text: text}}}
}

func jsonResult(v any) (*mcpResult, error) {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return textResult(string(data)), nil
}

func errorResult(err error) *mcpResult {
	r := textResult("Error: " + err.Error())
	r.IsError = true
	return r
}

// mcpTool is a tool offered to MCP clients
type mcpTool struct {
	Name        string
	Title       string
	Description string // for the LLM
	Summary     string // for the settings page
	Input       map[string]any

	ReadOnly    bool // does not change the database
	Destructive bool // deletes data
	Idempotent  bool
	OpenWorld   bool // makes the server browse the web
	DefaultOn   bool

	Run func(ctx context.Context, m *MCP, args json.RawMessage) (*mcpResult, error)
}

func (t mcpTool) definition() map[string]any {
	return map[string]any{
		"name":        t.Name,
		"title":       t.Title,
		"description": t.Description,
		"inputSchema": t.Input,
		"annotations": map[string]any{
			"title":           t.Title,
			"readOnlyHint":    t.ReadOnly,
			"destructiveHint": t.Destructive,
			"idempotentHint":  t.Idempotent,
			"openWorldHint":   t.OpenWorld,
		},
	}
}

// ---- JSON schema helpers

type props = map[string]any

func object(p props, required ...string) map[string]any {
	s := map[string]any{"type": "object", "properties": p}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

func str(description string) map[string]any {
	return map[string]any{"type": "string", "description": description}
}

func integer(description string, min, max, def int) map[string]any {
	s := map[string]any{"type": "integer", "description": description, "minimum": min}
	if max > 0 {
		s["maximum"] = max
	}
	if def != 0 {
		s["default"] = def
	}
	return s
}

func boolean(description string, def bool) map[string]any {
	return map[string]any{"type": "boolean", "description": description, "default": def}
}

func array(description string, items map[string]any) map[string]any {
	return map[string]any{"type": "array", "description": description, "items": items}
}

// browserOptions is the schema of scanOptions; threads only applies to start_scan
func browserOptions(withThreads bool) map[string]any {
	p := props{
		"window_x":   integer("Browser window width in pixels.", 1, 0, 1920),
		"window_y":   integer("Browser window height in pixels.", 1, 0, 1080),
		"full_page":  boolean("Capture the whole scrolled page instead of the visible window.", false),
		"format":     map[string]any{"type": "string", "enum": []string{"jpeg", "png"}, "description": "Screenshot format, jpeg by default."},
		"timeout":    integer("Seconds to wait for a page to load.", 1, 0, 60),
		"delay":      integer("Seconds to wait after the page loaded, before the screenshot.", 0, 0, 0),
		"user_agent": str("User-Agent header to send. A recent desktop Chrome by default."),
		"headers":    array("Extra HTTP headers, e.g. [\"Authorization: Bearer xxx\", \"Cookie: a=b\"].", map[string]any{"type": "string"}),
		"proxy":      str("Proxy for Chrome: http://, https://, socks4:// or socks5://host:port (e.g. Burp on http://127.0.0.1:8080)."),
	}
	if withThreads {
		p["threads"] = integer("Pages captured in parallel.", 1, maxScanThreads, 6)
	}
	return map[string]any{"type": "object", "description": "Optional browser settings.", "properties": p}
}

func decode(args json.RawMessage, v any) error {
	if err := json.Unmarshal(args, v); err != nil {
		return fmt.Errorf("invalid arguments: %w", err)
	}
	return nil
}

func clamp(v, def, max int) int {
	switch {
	case v <= 0:
		return def
	case v > max:
		return max
	}
	return v
}

func checkURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("invalid URL %q: use a full http:// or https:// URL", raw)
	}
	return nil
}

// ---- result formatting

type resultView struct {
	ID                    uint          `json:"id,omitempty"`
	URL                   string        `json:"url"`
	FinalURL              string        `json:"final_url,omitempty"`
	ProbedAt              string        `json:"probed_at"`
	ResponseCode          int           `json:"response_code"`
	ResponseReason        string        `json:"response_reason,omitempty"`
	Protocol              string        `json:"protocol,omitempty"`
	ContentLength         int64         `json:"content_length"`
	Title                 string        `json:"title"`
	Failed                bool          `json:"failed"`
	FailedReason          string        `json:"failed_reason,omitempty"`
	IsPDF                 bool          `json:"is_pdf,omitempty"`
	PerceptionHash        string        `json:"perception_hash,omitempty"`
	PerceptionHashGroupID uint          `json:"perception_hash_group_id,omitempty"`
	Technologies          []string      `json:"technologies"`
	Labels                []string      `json:"labels,omitempty"`
	Headers               []string      `json:"headers"`
	Cookies               []cookieView  `json:"cookies"`
	TLS                   *tlsView      `json:"tls,omitempty"`
	Network               []networkView `json:"network,omitempty"`
	NetworkTotal          int           `json:"network_total,omitempty"`
	Console               []consoleView `json:"console,omitempty"`
	ConsoleTotal          int           `json:"console_total,omitempty"`
	HTML                  *string       `json:"html,omitempty"`
	HTMLTruncated         bool          `json:"html_truncated,omitempty"`
}

type cookieView struct {
	Name     string `json:"name"`
	Value    string `json:"value"`
	Domain   string `json:"domain"`
	Path     string `json:"path"`
	HTTPOnly bool   `json:"http_only"`
	Secure   bool   `json:"secure"`
	Session  bool   `json:"session"`
}

type tlsView struct {
	Protocol    string   `json:"protocol"`
	Cipher      string   `json:"cipher"`
	SubjectName string   `json:"subject_name"`
	Issuer      string   `json:"issuer"`
	SanList     []string `json:"san_list"`
	ValidFrom   string   `json:"valid_from"`
	ValidTo     string   `json:"valid_to"`
}

type networkView struct {
	StatusCode int64  `json:"status_code"`
	URL        string `json:"url"`
	RemoteIP   string `json:"remote_ip,omitempty"`
	MIMEType   string `json:"mime_type,omitempty"`
	Error      string `json:"error,omitempty"`
}

type consoleView struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type viewOptions struct {
	HTML        bool
	HTMLMax     int
	Network     bool
	Console     bool
	MaxLogItems int
}

func view(r *models.Result, o viewOptions) resultView {
	v := resultView{
		ID: r.ID, URL: r.URL, FinalURL: r.FinalURL, ProbedAt: r.ProbedAt.Format("2006-01-02T15:04:05Z07:00"),
		ResponseCode: r.ResponseCode, ResponseReason: r.ResponseReason, Protocol: r.Protocol,
		ContentLength: r.ContentLength, Title: r.Title, Failed: r.Failed, FailedReason: r.FailedReason,
		IsPDF: r.IsPDF, PerceptionHash: r.PerceptionHash, PerceptionHashGroupID: r.PerceptionHashGroupId,
		Technologies: []string{}, Headers: []string{}, Cookies: []cookieView{},
	}
	for _, t := range r.Technologies {
		v.Technologies = append(v.Technologies, t.Value)
	}
	for _, h := range r.Headers {
		v.Headers = append(v.Headers, h.Key+": "+h.Value)
	}
	for _, c := range r.Cookies {
		v.Cookies = append(v.Cookies, cookieView{c.Name, c.Value, c.Domain, c.Path, c.HTTPOnly, c.Secure, c.Session})
	}
	if r.TLS.Protocol != "" {
		t := &tlsView{
			Protocol: r.TLS.Protocol, Cipher: r.TLS.Cipher, SubjectName: r.TLS.SubjectName, Issuer: r.TLS.Issuer,
			SanList: []string{}, ValidFrom: r.TLS.ValidFrom.Format("2006-01-02"), ValidTo: r.TLS.ValidTo.Format("2006-01-02"),
		}
		for _, s := range r.TLS.SanList {
			t.SanList = append(t.SanList, s.Value)
		}
		v.TLS = t
	}
	if o.Network {
		v.NetworkTotal = len(r.Network)
		for i, n := range r.Network {
			if i == o.MaxLogItems {
				break
			}
			v.Network = append(v.Network, networkView{n.StatusCode, n.URL, n.RemoteIP, n.MIMEType, n.Error})
		}
	}
	if o.Console {
		v.ConsoleTotal = len(r.Console)
		for i, c := range r.Console {
			if i == o.MaxLogItems {
				break
			}
			v.Console = append(v.Console, consoleView{c.Type, c.Value})
		}
	}
	if o.HTML {
		html := r.HTML
		if len(html) > o.HTMLMax {
			cut := o.HTMLMax
			for cut > 0 && !utf8.RuneStart(html[cut]) {
				cut--
			}
			html, v.HTMLTruncated = html[:cut], true
		}
		v.HTML = &html
	}
	return v
}

// ---- screenshots

// imageContent prepares a screenshot for a vision model: width capped,
// very tall pages cropped, re-encoded as JPEG when changed.
func imageContent(raw []byte, maxWidth int) (mcpContent, string, error) {
	img, format, err := image.Decode(bytes.NewReader(raw))
	if err != nil {
		return mcpContent{}, "", fmt.Errorf("could not decode the screenshot: %w", err)
	}
	b := img.Bounds()
	note := fmt.Sprintf("%dx%d", b.Dx(), b.Dy())

	changed := false
	if maxWidth > 0 && b.Dx() > maxWidth {
		img = resize.Resize(uint(maxWidth), 0, img, resize.Lanczos3)
		changed = true
	}
	if b = img.Bounds(); b.Dy() > maxImageHeight {
		crop := image.NewRGBA(image.Rect(0, 0, b.Dx(), maxImageHeight))
		draw.Draw(crop, crop.Bounds(), img, b.Min, draw.Src)
		img, changed = crop, true
		note += ", cropped to the top"
	}
	if !changed && len(raw) <= maxImageBytes && (format == "png" || format == "jpeg") {
		return mcpContent{Type: "image", Data: base64.StdEncoding.EncodeToString(raw), MimeType: "image/" + format}, note, nil
	}

	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 85}); err != nil {
		return mcpContent{}, "", err
	}
	b = img.Bounds()
	note += fmt.Sprintf(", sent as %dx%d", b.Dx(), b.Dy())
	return mcpContent{Type: "image", Data: base64.StdEncoding.EncodeToString(buf.Bytes()), MimeType: "image/jpeg"}, note, nil
}

func (m *MCP) detail(ctx context.Context, id int) (*models.Result, error) {
	data, err := m.callAPI(ctx, http.MethodGet, "/results/detail/"+strconv.Itoa(id), nil)
	if err != nil {
		return nil, fmt.Errorf("result %d: %w", id, err)
	}
	var r models.Result
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

func (m *MCP) screenshotBytes(r *models.Result) ([]byte, error) {
	if r.IsPDF {
		return nil, errors.New("this result was saved as a PDF, not an image")
	}
	if r.Screenshot != "" { // stored in the database (--write-screenshot)
		return base64.StdEncoding.DecodeString(r.Screenshot)
	}
	if r.Filename == "" {
		return nil, errors.New("this result has no screenshot")
	}
	data, err := os.ReadFile(filepath.Join(m.screenshotPath, filepath.Base(r.Filename)))
	if err != nil {
		return nil, fmt.Errorf("screenshot file not found: %s", filepath.Base(r.Filename))
	}
	return data, nil
}

// ---- tools

type listRow struct {
	ID              uint     `json:"id"`
	URL             string   `json:"url"`
	FinalURL        string   `json:"final_url,omitempty"`
	ResponseCode    int      `json:"response_code"`
	Title           string   `json:"title"`
	Failed          bool     `json:"failed,omitempty"`
	FailedReason    string   `json:"failed_reason,omitempty"`
	ProbedAt        string   `json:"probed_at"`
	PerceptionGroup uint     `json:"perception_group,omitempty"`
	Technologies    []string `json:"technologies"`
	Labels          []string `json:"labels,omitempty"`
}

var mcpTools = []mcpTool{
	{
		Name:  "get_statistics",
		Title: "Get statistics",
		Description: "Overview of the gowitness database and server: number of results (and failed ones), " +
			"first and last capture time, results per HTTP status code, number of headers, network and console logs, " +
			"database size, the labels with their number of results, gowitness version, running and queued scans, " +
			"and scan limits. Start here to see what is available.",
		Summary:  "Database and server overview: counts, status codes, dates, running scans.",
		Input:    object(props{}),
		ReadOnly: true, Idempotent: true, DefaultOn: true,
		Run: func(ctx context.Context, m *MCP, _ json.RawMessage) (*mcpResult, error) {
			data, err := m.callAPI(ctx, http.MethodGet, "/statistics", nil)
			if err != nil {
				return nil, err
			}
			stats := map[string]any{}
			if err := json.Unmarshal(data, &stats); err != nil {
				return nil, err
			}

			var failed int64
			m.db.Model(&models.Result{}).Where("failed = ?", true).Count(&failed)
			stats["failed_results"] = failed
			var first, last models.Result
			if m.db.Select("probed_at").Order("probed_at ASC").Limit(1).Find(&first).RowsAffected > 0 {
				stats["first_capture"] = first.ProbedAt.Format(time.RFC3339)
			}
			if m.db.Select("probed_at").Order("probed_at DESC").Limit(1).Find(&last).RowsAffected > 0 {
				stats["last_capture"] = last.ProbedAt.Format(time.RFC3339)
			}

			queued, running := m.scanner.Active()
			labels, err := m.scanner.Labels(50)
			if err != nil {
				return nil, err
			}
			stats["gowitness_version"] = version.Version
			stats["scans_running"] = running
			stats["scans_queued"] = queued
			stats["labels"] = labels
			stats["limits"] = map[string]any{
				"max_urls_per_scan": maxScanTargets, "largest_cidr_ipv4": fmt.Sprintf("/%d", 32-maxCIDRBits),
				"max_parallel_pages": maxScanThreads, "scans_running_at_once": maxRunningScans,
			}
			return jsonResult(stats)
		},
	},
	{
		Name:  "list_results",
		Title: "List results",
		Description: "List captured results, newest first: id, URL, final URL after redirects, HTTP status code, page title, " +
			"technologies, capture time, and the failure reason for failed captures. " +
			"Filter by label (see get_statistics), status codes, technologies (exact names from list_technologies) or failure. " +
			"group_by_perception orders visually similar pages next to each other (same perception_group). " +
			"For text search use search_results. total is the number of results matching the filters.",
		Summary: "Browse results, newest first, filtered by status code, technology or failure.",
		Input: object(props{
			"page":                integer("Page number, starting at 1.", 1, 0, 1),
			"limit":               integer("Results per page.", 1, maxListLimit, 25),
			"status_codes":        array("Only these HTTP status codes, e.g. [200, 401, 403].", map[string]any{"type": "integer"}),
			"technologies":        array("Only results using one of these technologies, exact names from list_technologies.", map[string]any{"type": "string"}),
			"failed":              map[string]any{"type": "boolean", "description": "true: only failed captures, false: only successful ones. Omit for both."},
			"label":               str("Only results stored with this label, e.g. a project or an engagement (see get_statistics)."),
			"group_by_perception": boolean("Order by perception group, so that visually similar pages are next to each other.", false),
		}),
		ReadOnly: true, Idempotent: true, DefaultOn: true,
		Run: func(ctx context.Context, m *MCP, args json.RawMessage) (*mcpResult, error) {
			var a struct {
				Page         int      `json:"page"`
				Limit        int      `json:"limit"`
				StatusCodes  []int    `json:"status_codes"`
				Technologies []string `json:"technologies"`
				Failed       *bool    `json:"failed"`
				Label        string   `json:"label"`
				Perception   bool     `json:"group_by_perception"`
			}
			if err := decode(args, &a); err != nil {
				return nil, err
			}
			page, limit := clamp(a.Page, 1, 1<<30), clamp(a.Limit, 25, maxListLimit)

			filter := func(q *gorm.DB) *gorm.DB {
				if len(a.StatusCodes) > 0 {
					q = q.Where("response_code IN ?", a.StatusCodes)
				}
				if len(a.Technologies) > 0 {
					q = q.Where("id IN (?)", m.db.Model(&models.Technology{}).Select("result_id").Where("value IN ?", a.Technologies))
				}
				if a.Failed != nil {
					q = q.Where("failed = ?", *a.Failed)
				}
				if a.Label != "" {
					q = q.Where("id IN (?)", m.db.Model(&resultLabel{}).Select("result_id").Where("label = ?", a.Label))
				}
				return q
			}
			var total int64
			if err := filter(m.db.WithContext(ctx).Model(&models.Result{})).Count(&total).Error; err != nil {
				return nil, err
			}
			order := "id DESC"
			if a.Perception {
				order = "perception_hash_group_id DESC, id DESC"
			}
			var found []models.Result
			err := filter(m.db.WithContext(ctx).Model(&models.Result{})).
				Select("id", "url", "final_url", "response_code", "title", "failed", "failed_reason", "probed_at", "perception_hash_group_id").
				Preload("Technologies").Order(order).Limit(limit).Offset((page - 1) * limit).Find(&found).Error
			if err != nil {
				return nil, err
			}

			ids := make([]uint, len(found))
			for n, r := range found {
				ids[n] = r.ID
			}
			labels, err := m.scanner.LabelsOf(ids)
			if err != nil {
				return nil, err
			}
			rows := []listRow{}
			for _, r := range found {
				row := listRow{
					ID: r.ID, URL: r.URL, ResponseCode: r.ResponseCode, Title: r.Title, Failed: r.Failed,
					FailedReason: r.FailedReason, ProbedAt: r.ProbedAt.Format(time.RFC3339),
					PerceptionGroup: r.PerceptionHashGroupId, Technologies: []string{},
				}
				if r.FinalURL != r.URL {
					row.FinalURL = r.FinalURL
				}
				for _, t := range r.Technologies {
					row.Technologies = append(row.Technologies, t.Value)
				}
				row.Labels = labels[r.ID]
				rows = append(rows, row)
			}
			return jsonResult(map[string]any{"page": page, "limit": limit, "total": total, "returned": len(rows), "results": rows})
		},
	},
	{
		Name:  "search_results",
		Title: "Search results",
		Description: "Search results with the syntax of the web interface. Free text matches the URL, final URL and page title. " +
			"Operators narrow the search:\n" +
			"- title:<text> page title\n" +
			"- body:<text> HTML body\n" +
			"- tech:<text> detected technology\n" +
			"- header:<text> HTTP response header value\n" +
			"- p:<hash> perception hash, finds visually similar pages (the hash comes from get_result)\n" +
			"Quote values with spaces: title:\"sign in\". Several operators return the union of their matches. " +
			"Matching is a case insensitive substring match. Each match lists the fields that matched.",
		Summary: "Search by text, title, HTML body, technology, header or perception hash.",
		Input: object(props{
			"query": str("Search query, e.g. `tech:jenkins`, `title:\"sign in\" header:nginx` or `admin`."),
			"limit": integer("Maximum results to return.", 1, maxSearchLimit, 50),
		}, "query"),
		ReadOnly: true, Idempotent: true, DefaultOn: true,
		Run: func(ctx context.Context, m *MCP, args json.RawMessage) (*mcpResult, error) {
			var a struct {
				Query string `json:"query"`
				Limit int    `json:"limit"`
			}
			if err := decode(args, &a); err != nil {
				return nil, err
			}
			if strings.TrimSpace(a.Query) == "" {
				return nil, errors.New("query is required")
			}
			data, err := m.callAPI(ctx, http.MethodPost, "/search", map[string]string{"query": a.Query})
			if err != nil {
				return nil, err
			}
			var found []map[string]any
			if err := json.Unmarshal(data, &found); err != nil {
				return nil, err
			}
			total := len(found)
			found = found[:min(total, clamp(a.Limit, 50, maxSearchLimit))]
			for _, r := range found {
				delete(r, "screenshot") // base64 image, use get_screenshot
			}
			if found == nil {
				found = []map[string]any{}
			}
			return jsonResult(map[string]any{"total_matches": total, "returned": len(found), "results": found})
		},
	},
	{
		Name:  "get_result",
		Title: "Get result details",
		Description: "Everything gowitness recorded for one result: URL and final URL, status, title, technologies, labels, " +
			"response headers, cookies, TLS certificate (issuer, subject, SANs, validity), perception hash. " +
			"The HTML body, the network requests and the console messages are large: they are only included on request.",
		Summary: "Full details of a result: headers, cookies, TLS, technologies, optional HTML and logs.",
		Input: object(props{
			"id":              integer("Result id, from list_results, search_results or scan_status.", 1, 0, 0),
			"include_html":    boolean("Include the HTML body.", false),
			"html_max_chars":  integer("Truncate the HTML body to this many bytes.", 1, 200000, 20000),
			"include_network": boolean("Include the network requests made by the page (URL, status, remote IP, MIME type).", false),
			"include_console": boolean("Include the browser console messages.", false),
			"max_log_entries": integer("Maximum network and console entries.", 1, maxLogEntries, 100),
		}, "id"),
		ReadOnly: true, Idempotent: true, DefaultOn: true,
		Run: func(ctx context.Context, m *MCP, args json.RawMessage) (*mcpResult, error) {
			var a struct {
				ID       int  `json:"id"`
				HTML     bool `json:"include_html"`
				HTMLMax  int  `json:"html_max_chars"`
				Network  bool `json:"include_network"`
				Console  bool `json:"include_console"`
				MaxItems int  `json:"max_log_entries"`
			}
			if err := decode(args, &a); err != nil {
				return nil, err
			}
			if a.ID <= 0 {
				return nil, errors.New("id is required")
			}
			r, err := m.detail(ctx, a.ID)
			if err != nil {
				return nil, err
			}
			v := view(r, viewOptions{
				HTML: a.HTML, HTMLMax: clamp(a.HTMLMax, 20000, 200000),
				Network: a.Network, Console: a.Console, MaxLogItems: clamp(a.MaxItems, 100, maxLogEntries),
			})
			labels, err := m.scanner.LabelsOf([]uint{r.ID})
			if err != nil {
				return nil, err
			}
			v.Labels = labels[r.ID]
			return jsonResult(v)
		},
	},
	{
		Name:  "get_screenshot",
		Title: "Get screenshot",
		Description: "The screenshot of a stored result, as an image you can look at: login form, default install page, " +
			"error page, admin panel, exposed data... Wide images are scaled down to max_width, " +
			"full-page captures taller than 8000 pixels are cropped to the top.",
		Summary: "The screenshot of a result, as an image the LLM can see.",
		Input: object(props{
			"id":        integer("Result id, from list_results, search_results or scan_status.", 1, 0, 0),
			"max_width": integer("Scale the image down to this width in pixels. 0 keeps the original size.", 0, 8000, defaultImageWidth),
		}, "id"),
		ReadOnly: true, Idempotent: true, DefaultOn: true,
		Run: func(ctx context.Context, m *MCP, args json.RawMessage) (*mcpResult, error) {
			a := struct {
				ID       int `json:"id"`
				MaxWidth int `json:"max_width"`
			}{MaxWidth: defaultImageWidth}
			if err := decode(args, &a); err != nil {
				return nil, err
			}
			if a.ID <= 0 {
				return nil, errors.New("id is required")
			}
			r, err := m.detail(ctx, a.ID)
			if err != nil {
				return nil, err
			}
			raw, err := m.screenshotBytes(r)
			if err != nil {
				return nil, err
			}
			img, note, err := imageContent(raw, a.MaxWidth)
			if err != nil {
				return nil, err
			}
			caption := fmt.Sprintf("Screenshot of %s (result %d, HTTP %d, %q, %s)", r.URL, r.ID, r.ResponseCode, r.Title, note)
			return &mcpResult{Content: []mcpContent{{Type: "text", Text: caption}, img}}, nil
		},
	},
	{
		Name:  "list_technologies",
		Title: "List technologies",
		Description: "Every technology detected across all results (web servers, frameworks, CMS, JavaScript libraries...). " +
			"Use the exact names with list_results, or with tech: in search_results.",
		Summary:  "All technologies detected in the results.",
		Input:    object(props{}),
		ReadOnly: true, Idempotent: true, DefaultOn: true,
		Run: func(ctx context.Context, m *MCP, _ json.RawMessage) (*mcpResult, error) {
			data, err := m.callAPI(ctx, http.MethodGet, "/results/technology", nil)
			if err != nil {
				return nil, err
			}
			var v any
			json.Unmarshal(data, &v)
			return jsonResult(v)
		},
	},
	{
		Name:  "screenshot_url",
		Title: "Screenshot a URL",
		Description: "Open one URL now in headless Chrome on the gowitness server, wait for it, and return the page details " +
			"(status, title, headers, TLS, technologies) with its screenshot. Not stored unless save is true; " +
			"a saved capture gets an id like any scan result. For several URLs use start_scan. " +
			"The request comes from the gowitness server, so it reaches what that server can reach. " +
			"Takes up to the timeout (60 seconds by default).",
		Summary: "Capture one URL now and see it, optionally stored. The server browses the URL.",
		Input: object(props{
			"url":                str("Full URL, with http:// or https://."),
			"save":               boolean("Store the result in the database, like a scan result.", false),
			"label":              str("With save: label of the stored result, e.g. a project or an engagement."),
			"include_screenshot": boolean("Return the screenshot as an image.", true),
			"max_width":          integer("Scale the image down to this width in pixels. 0 keeps the original size.", 0, 8000, defaultImageWidth),
			"options":            browserOptions(false),
		}, "url"),
		OpenWorld: true, DefaultOn: true,
		Run: func(ctx context.Context, m *MCP, args json.RawMessage) (*mcpResult, error) {
			a := struct {
				URL        string       `json:"url"`
				Save       bool         `json:"save"`
				Label      string       `json:"label"`
				Screenshot *bool        `json:"include_screenshot"`
				MaxWidth   int          `json:"max_width"`
				Options    *scanOptions `json:"options"`
			}{MaxWidth: defaultImageWidth}
			if err := decode(args, &a); err != nil {
				return nil, err
			}
			if err := checkURL(a.URL); err != nil {
				return nil, err
			}
			if a.Options != nil {
				a.Options.Threads = 0
			}
			r, err := m.scanner.Capture(a.URL, a.Options, a.Save, "mcp", a.Label)
			if err != nil {
				return nil, err
			}
			summary, err := json.MarshalIndent(view(r, viewOptions{}), "", "  ")
			if err != nil {
				return nil, err
			}
			result := textResult(string(summary))
			if r.Failed {
				result.IsError = true
				return result, nil
			}
			if a.Screenshot == nil || *a.Screenshot {
				var raw []byte
				if a.Save {
					raw, err = m.screenshotBytes(r) // written to disk with the result
				} else {
					raw, err = base64.StdEncoding.DecodeString(r.Screenshot)
				}
				if err != nil {
					return nil, err
				}
				img, _, err := imageContent(raw, a.MaxWidth)
				if err != nil {
					return nil, err
				}
				result.Content = append(result.Content, img)
			}
			return result, nil
		},
	},
	{
		Name:  "start_scan",
		Title: "Start a scan",
		Description: "Screenshot many targets in the background and store the results. Combine any of these sources:\n" +
			"- urls: full http:// or https:// URLs\n" +
			"- cidrs: networks or single IPs (e.g. 10.0.0.0/24), probed on ports (80 and 443 by default): " +
			"port 80 in http, 443 in https, other ports in both\n" +
			"- nmap_xml: the content of an nmap XML report (-oX); open ports with a web service are used, " +
			"or every open port with nmap_all_ports\n" +
			"- nessus_xml: the content of a .nessus export; web services found by Service Detection are used\n" +
			fmt.Sprintf("Up to %d URLs per scan, duplicates removed. ", maxScanTargets) +
			"A label (e.g. the engagement name) tags the stored results, for list_results. " +
			fmt.Sprintf("At most %d scans run at once, the others wait in a queue. ", maxRunningScans) +
			"Returns a scan_id at once: follow it with scan_status, then use the result ids with get_result or get_screenshot. " +
			"Unreachable targets are not stored. The requests come from the gowitness server.",
		Summary: "Scan URLs, CIDRs, an nmap or a Nessus export in the background. The server browses the targets.",
		Input: object(props{
			"urls":           array("Full URLs, with http:// or https://.", map[string]any{"type": "string"}),
			"cidrs":          array("Networks or IPs, e.g. [\"10.0.0.0/24\", \"192.168.1.10\"].", map[string]any{"type": "string"}),
			"ports":          array("Ports to probe on the cidrs, e.g. [80, 443, 8080, 8443]. Default [80, 443].", map[string]any{"type": "integer"}),
			"nmap_xml":       str("Content of an nmap XML report (nmap -oX)."),
			"nmap_all_ports": boolean("Use every open port of the nmap report, not only the ones nmap identified as web services.", false),
			"nessus_xml":     str("Content of a .nessus export."),
			"hostnames":      boolean("Also probe the hostnames found in the nmap or Nessus export (virtual hosts).", false),
			"label":          str("Label of the stored results, e.g. the engagement or project name."),
			"options":        browserOptions(true),
		}),
		OpenWorld: true, DefaultOn: true,
		Run: func(ctx context.Context, m *MCP, args json.RawMessage) (*mcpResult, error) {
			var a struct {
				scanSources
				Label   string       `json:"label"`
				Options *scanOptions `json:"options"`
			}
			if err := decode(args, &a); err != nil {
				return nil, err
			}
			targets, sources, err := a.targets()
			if err != nil {
				return nil, err
			}
			job, err := m.scanner.Start(targets, sources, a.Options, "mcp", a.Label)
			if err != nil {
				return nil, err
			}
			return jsonResult(map[string]any{
				"scan_id": job.ID, "status": job.view(false).Status, "targets": len(targets), "sources": sources,
				"targets_preview": targets[:min(len(targets), 20)],
				"next":            "The scan runs in the background: call scan_status with this scan_id until status is done.",
			})
		},
	},
	{
		Name:  "scan_status",
		Title: "Scan status",
		Description: "Follow the scans: status (queued, running or done), who started it (mcp or an integration), label, " +
			"number of targets, results stored so far, duration, and with a scan_id the ids of the stored results " +
			"(use them with get_result or get_screenshot). results_stored can stay lower than targets: unreachable targets " +
			"are not stored. Without scan_id, lists the recent scans, including the ones started by integrations. " +
			"Scans are tracked in memory: the list is empty after a server restart.",
		Summary:  "Progress and result ids of the scans, including the ones started by integrations.",
		Input:    object(props{"scan_id": str("Scan id returned by start_scan. Omit to list the recent scans.")}),
		ReadOnly: true, Idempotent: true, DefaultOn: true,
		Run: func(ctx context.Context, m *MCP, args json.RawMessage) (*mcpResult, error) {
			var a struct {
				ScanID string `json:"scan_id"`
			}
			if err := decode(args, &a); err != nil {
				return nil, err
			}
			if a.ScanID == "" {
				scans := []scanView{}
				for _, j := range m.scanner.Jobs() {
					scans = append(scans, j.view(false))
				}
				return jsonResult(map[string]any{"scans": scans})
			}
			if j := m.scanner.Job(a.ScanID); j != nil {
				return jsonResult(j.view(true))
			}
			return nil, fmt.Errorf("unknown scan_id %q (scans are kept in memory, the list is lost when the server restarts)", a.ScanID)
		},
	},
	{
		Name:        "delete_result",
		Title:       "Delete a result",
		Description: "Permanently delete one result and everything recorded with it (headers, cookies, logs, TLS details). Cannot be undone.",
		Summary:     "Permanently delete a result.",
		Input: object(props{
			"id": integer("Result id to delete.", 1, 0, 0),
		}, "id"),
		Destructive: true, Idempotent: true, DefaultOn: false,
		Run: func(ctx context.Context, m *MCP, args json.RawMessage) (*mcpResult, error) {
			var a struct {
				ID int `json:"id"`
			}
			if err := decode(args, &a); err != nil {
				return nil, err
			}
			if a.ID <= 0 {
				return nil, errors.New("id is required")
			}
			var found int64
			if err := m.db.Model(&models.Result{}).Where("id = ?", a.ID).Count(&found).Error; err != nil {
				return nil, err
			}
			if found == 0 {
				return nil, fmt.Errorf("result %d not found", a.ID)
			}
			if _, err := m.callAPI(ctx, http.MethodPost, "/results/delete", map[string]int{"id": a.ID}); err != nil {
				return nil, err
			}
			m.db.Where("result_id = ?", a.ID).Delete(&resultLabel{})
			return textResult(fmt.Sprintf("Result %d deleted.", a.ID)), nil
		},
	},
}
