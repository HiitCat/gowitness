package web

import (
	"net/http"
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

	r.Use(middleware.Logger)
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
	r.Route("/settings", func(r chi.Router) {
		r.Use(auth.RequireSession)
		r.Get("/", auth.Settings)
		r.Post("/password", auth.ChangePassword)
		r.Post("/keys", auth.CreateKey)
		r.Post("/keys/revoke", auth.RevokeKey)
		r.Post("/api-auth", auth.SetAPIAuth)
	})

	r.Route("/api", func(r chi.Router) {
		r.Use(isJSON)
		r.Get("/ping", apih.PingHandler)
		r.Get("/statistics", apih.StatisticsHandler)
		r.Get("/wappalyzer", apih.WappalyzerHandler)
		r.Post("/search", apih.SearchHandler)
		r.Post("/submit", apih.SubmitHandler)
		r.Post("/submit/single", apih.SubmitSingleHandler)

		r.Get("/results/gallery", apih.GalleryHandler)
		r.Get("/results/list", apih.ListHandler)
		r.Get("/results/detail/{id}", apih.DetailHandler)
		r.Post("/results/delete", apih.DeleteResultHandler)
		r.Get("/results/technology", apih.TechnologyListHandler)
	})

	// screenshot files
	r.Mount("/screenshots", http.StripPrefix("/screenshots/", http.FileServer(http.Dir(s.ScreenshotPath))))

	// swagger documentation
	r.Get("/swagger/*", httpSwagger.Handler(httpSwagger.URL("/swagger/doc.json")))

	// the spa
	r.Handle("/*", SpaHandler())

	log.Info("starting web server", "host", s.Host, "port", s.Port)
	if err := http.ListenAndServe(s.Host+":"+strconv.Itoa(s.Port), r); err != nil {
		log.Error("server listen error", "err", err)
	}
}
