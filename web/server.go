package web

import (
	"net/http"
	"path"
	"strconv"
	"strings"

	"github.com/sensepost/gowitness/web/docs"
	httpSwagger "github.com/swaggo/http-swagger"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/sensepost/gowitness/pkg/log"
	"github.com/sensepost/gowitness/web/api"
)

// Server is a web server
type Server struct {
	Host           string
	Port           int
	DbUri          string
	ScreenshotPath string
}

// NewServer returns a new server intance
func NewServer(host string, port int, dburi string, screenshotpath string) *Server {
	return &Server{
		Host:           host,
		Port:           port,
		DbUri:          dburi,
		ScreenshotPath: screenshotpath,
	}
}

// requestLogger logs every request except the long polls of the integrations,
// which would add a line per minute and per integration
func requestLogger(next http.Handler) http.Handler {
	logged := middleware.Logger(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/integrations/self/wait" {
			next.ServeHTTP(w, r)
			return
		}
		logged.ServeHTTP(w, r)
	})
}

// isJSON sets the Content-Type header to application/json
func isJSON(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		next.ServeHTTP(w, r)
	})
}

// Run a server
func (s *Server) Run() {

	// configure our swagger docs
	docs.SwaggerInfo.Title = "gowitness v3 api"
	docs.SwaggerInfo.Description = "API documentation for gowitness v3"
	docs.SwaggerInfo.Version = "1.0"
	docs.SwaggerInfo.BasePath = "/api"
	// document the API key, for the "Authorize" button of the Swagger UI
	docs.SwaggerInfo.SwaggerTemplate = strings.Replace(docs.SwaggerInfo.SwaggerTemplate, `"swagger": "2.0",`, `"swagger": "2.0",
    "securityDefinitions": { "ApiKeyAuth": { "type": "apiKey", "in": "header", "name": "X-API-Key",
        "description": "API key created in Settings. Not needed if API authentication is disabled." } },
    "security": [ { "ApiKeyAuth": [] } ],`, 1)

	// get the router ready
	r := chi.NewRouter()

	r.Use(requestLogger)
	r.Use(middleware.CleanPath)
	r.Use(middleware.RealIP)
	r.Use(middleware.Recoverer)

	apih, err := api.NewApiHandler(s.DbUri, s.ScreenshotPath)
	if err != nil {
		log.Error("could not get api handler up", "err", err)
		return
	}

	// authentication: everything below needs a session or an API key
	auth, err := NewAuth(apih.DB)
	if err != nil {
		log.Error("could not set up authentication", "err", err)
		return
	}
	r.Use(http.NewCrossOriginProtection().Handler) // rejects cross-site form posts (CSRF)
	r.Use(auth.Middleware)

	r.Get("/login", auth.LoginPage)
	r.Post("/login", auth.Login)
	r.Post("/logout", auth.Logout)

	apiRouter := chi.NewRouter()
	apiRouter.Use(isJSON)
	apiRouter.Get("/ping", apih.PingHandler)
	apiRouter.Get("/statistics", apih.StatisticsHandler)
	apiRouter.Get("/wappalyzer", apih.WappalyzerHandler)
	apiRouter.Post("/search", apih.SearchHandler)
	apiRouter.Post("/submit", apih.SubmitHandler)
	apiRouter.Post("/submit/single", apih.SubmitSingleHandler)
	apiRouter.Get("/results/gallery", apih.GalleryHandler)
	apiRouter.Get("/results/list", apih.ListHandler)
	apiRouter.Get("/results/detail/{id}", apih.DetailHandler)
	apiRouter.Post("/results/delete", apih.DeleteResultHandler)
	apiRouter.Get("/results/technology", apih.TechnologyListHandler)

	// scans started from the MCP server and from integrations
	activity := NewActivity()
	activity.add("info", "server", "gowitness started.")
	scanner, err := NewScanner(apih.DB, apih.DbURI, s.ScreenshotPath, activity)
	if err != nil {
		log.Error("could not set up the scanner", "err", err)
		return
	}

	// integration API, for integration keys only (see INTEGRATIONS.md)
	integrations, err := NewIntegrations(apih.DB, auth, scanner, activity)
	if err != nil {
		log.Error("could not set up the integrations", "err", err)
		return
	}
	apiRouter.Route("/integrations/self", func(r chi.Router) {
		r.Use(integrations.RequireIntegration)
		r.Get("/", integrations.Whoami)
		r.Post("/status", integrations.ReportStatus)
		r.Get("/wait", integrations.Wait)
		r.Post("/filter", integrations.Filter)
		r.Get("/scans", integrations.ListScans)
		r.Post("/scans", integrations.StartScan)
		r.Get("/scans/{id}", integrations.ScanStatus)
	})
	r.Mount("/api", apiRouter)

	// MCP server, it calls the api router in process
	mcp, err := NewMCP(apih.DB, apiRouter, s.ScreenshotPath, auth, scanner)
	if err != nil {
		log.Error("could not set up the MCP server", "err", err)
		return
	}
	r.Handle("/mcp", mcp)

	r.Route("/settings", func(r chi.Router) {
		r.Use(auth.RequireSession)
		r.Get("/", auth.Settings)
		r.Post("/password", auth.ChangePassword)
		r.Post("/keys", auth.CreateKey)
		r.Post("/keys/revoke", auth.RevokeKey)
		r.Post("/api-auth", auth.SetAPIAuth)
		r.Get("/mcp", mcp.Page)
		r.Post("/mcp/state", mcp.SetState)
		r.Post("/mcp/tools", mcp.SetTools)
		r.Post("/mcp/keys", mcp.CreateKey)
		r.Post("/mcp/keys/revoke", mcp.RevokeKey)
		activityPage := NewActivityPage(activity, scanner, integrations)
		r.Get("/activity", activityPage.Page)
		r.Get("/activity/state", activityPage.State)
		r.Post("/activity/scans/{id}/cancel", activityPage.Cancel)
		r.Get("/integrations", integrations.Page)
		r.Post("/integrations", integrations.Create)
		r.Get("/integrations/state", integrations.State)
		r.Post("/integrations/{id}/sync", integrations.Sync)
		r.Post("/integrations/{id}/key", integrations.RegenerateKey)
		r.Post("/integrations/{id}/delete", integrations.Delete)
	})

	// screenshot files
	r.Mount("/screenshots", http.StripPrefix("/screenshots/", http.FileServer(http.Dir(s.ScreenshotPath))))

	// swagger documentation
	r.Get("/swagger/*", swaggerHandler())
	r.Get("/swagger", func(w http.ResponseWriter, r *http.Request) { // also /swagger/, cleaned
		http.Redirect(w, r, "/swagger/index.html", http.StatusMovedPermanently)
	})

	// the spa
	r.Handle("/*", SpaHandler())

	log.Info("starting web server", "host", s.Host, "port", s.Port)
	if err := http.ListenAndServe(s.Host+":"+strconv.Itoa(s.Port), r); err != nil {
		log.Error("server listen error", "err", err)
	}
}

// swaggerHandler serves the API documentation. http-swagger takes the path
// prefix of its files from the first request it gets, once: a first request
// to a deeper path (/swagger/a/b, from a scanner for example) makes every file
// answer 404 until the server restarts. It gets a clean address instead, without
// the query string, which it would take as part of the file name.
func swaggerHandler() http.HandlerFunc {
	h := httpSwagger.Handler(httpSwagger.URL("/swagger/doc.json"))
	return func(w http.ResponseWriter, r *http.Request) {
		file := ""
		if rest := chi.URLParam(r, "*"); rest != "" {
			file = path.Base("/" + rest)
		}
		clean := r.Clone(r.Context())
		clean.URL.Path, clean.URL.RawPath, clean.URL.RawQuery = "/swagger/"+file, "", ""
		clean.RequestURI = clean.URL.RequestURI()
		h(w, clean)
	}
}
