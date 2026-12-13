package web

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sensepost/gowitness/pkg/log"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

const (
	defaultUser   = "gowitness"
	sessionCookie = "gw_session"
	sessionTTL    = 12 * time.Hour
	bcryptCost    = 12
	minPassword   = 12
	maxPassword   = 72 // bcrypt limit, in bytes
	maxFormBytes  = 4096
)

// request context keys: viaSession marks a session cookie (true), keyIDCtx the id of the key used (uint)
type ctxKey int

const (
	viaSession ctxKey = iota
	keyIDCtx
)

// authUser stores the password hash of the single user (table auth_users)
type authUser struct {
	ID           uint `gorm:"primaryKey"`
	PasswordHash string
}

// key scopes: an API key only works on the REST API, an MCP key only on /mcp,
// an integration key only on /api/integrations/self
const (
	scopeAPI         = "api"
	scopeMCP         = "mcp"
	scopeIntegration = "integration"
)

var keyPrefix = map[string]string{scopeAPI: "gw_", scopeMCP: "gwmcp_", scopeIntegration: "gwint_"}

// apiKey stores the SHA-256 of a key, never the key itself
type apiKey struct {
	ID        uint `gorm:"primaryKey"`
	Name      string
	Hash      string `gorm:"uniqueIndex;size:64"`
	Scope     string `gorm:"size:16;default:api;index"` // keys created before scopes are API keys
	CreatedAt time.Time
}

func (apiKey) TableName() string { return "auth_api_keys" }

// authSettings stores the server settings (table auth_settings)
type authSettings struct {
	ID      uint `gorm:"primaryKey"`
	APIAuth bool
}

var (
	// publicPaths never need authentication
	publicPaths = []string{"/login", "/favico.ico", "/swagger"}
	// restPaths accept API keys, /mcp accepts MCP keys, the integration API integration keys
	restPaths        = []string{"/api", "/screenshots"}
	mcpPaths         = []string{"/mcp"}
	integrationPaths = []string{"/api/integrations/self"}
	// apiPaths are public when API authentication is turned off
	apiPaths = append(append([]string{}, restPaths...), mcpPaths...)
)

// keyScope is the scope of the keys accepted on p, "" when keys are not accepted
func keyScope(p string) string {
	switch {
	case under(p, integrationPaths): // below /api, so checked first
		return scopeIntegration
	case under(p, restPaths):
		return scopeAPI
	case under(p, mcpPaths):
		return scopeMCP
	}
	return ""
}

// under reports whether p is one of the prefixes or below one of them
func under(p string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if p == prefix || strings.HasPrefix(p, prefix+"/") {
			return true
		}
	}
	return false
}

// Auth protects the server for a single user: session cookie or API key.
type Auth struct {
	user       string
	db         *gorm.DB
	envManaged bool        // password comes from GOWITNESS_PASSWORD_HASH
	apiAuth    atomic.Bool // false: apiPaths need no authentication

	mu       sync.RWMutex
	passHash []byte
	sessions map[string]time.Time

	loginMu sync.Mutex // serialises password checks (anti brute force)
}

// NewAuth uses GOWITNESS_PASSWORD_HASH (bcrypt) if set, else the hash stored in
// the database. On first start a random password is generated and logged once.
func NewAuth(db *gorm.DB) (*Auth, error) {
	a := &Auth{
		user:     os.Getenv("GOWITNESS_USER"),
		db:       db,
		sessions: map[string]time.Time{},
	}
	if a.user == "" {
		a.user = defaultUser
	}
	if err := db.AutoMigrate(&authUser{}, &apiKey{}, &authSettings{}); err != nil {
		return nil, err
	}

	var settings authSettings
	if err := db.Limit(1).Find(&settings).Error; err != nil {
		return nil, err
	}
	a.apiAuth.Store(settings.ID == 0 || settings.APIAuth) // enabled by default
	if !a.apiAuth.Load() {
		log.Warn("API authentication is disabled, the API is public")
	}

	if env := os.Getenv("GOWITNESS_PASSWORD_HASH"); env != "" {
		if _, err := bcrypt.Cost([]byte(env)); err != nil {
			return nil, errors.New("GOWITNESS_PASSWORD_HASH is not a bcrypt hash")
		}
		a.passHash, a.envManaged = []byte(env), true
		return a, nil
	}

	var stored authUser
	if err := db.Limit(1).Find(&stored).Error; err != nil {
		return nil, err
	}
	if stored.ID != 0 {
		a.passHash = []byte(stored.PasswordHash)
		return a, nil
	}

	password := randomHex(12)
	if err := a.storePassword(password); err != nil {
		return nil, err
	}
	log.Warn("generated a password, it is shown only once", "user", a.user, "password", password)
	return a, nil
}

func (a *Auth) storePassword(password string) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcryptCost)
	if err != nil {
		return err
	}
	if err := a.db.Save(&authUser{ID: 1, PasswordHash: string(hash)}).Error; err != nil {
		return err
	}
	a.mu.Lock()
	a.passHash = hash
	a.mu.Unlock()
	return nil
}

func (a *Auth) checkPassword(password string) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return bcrypt.CompareHashAndPassword(a.passHash, []byte(password)) == nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b) // never fails since Go 1.24
	return hex.EncodeToString(b)
}

func hashKey(k string) string {
	h := sha256.Sum256([]byte(k))
	return hex.EncodeToString(h[:])
}

// apiKeyFrom reads the key from X-API-Key or Authorization: Bearer
func apiKeyFrom(r *http.Request) string {
	if k := r.Header.Get("X-API-Key"); k != "" {
		return k
	}
	if k, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "); ok {
		return strings.TrimSpace(k)
	}
	return ""
}

// lookupKey returns the id of a valid key of this scope
func (a *Auth) lookupKey(k, scope string) (uint, bool) {
	if k == "" || scope == "" {
		return 0, false
	}
	var key apiKey
	err := a.db.Where("hash = ? AND scope = ?", hashKey(k), scope).Limit(1).Find(&key).Error
	return key.ID, err == nil && key.ID != 0
}

func (a *Auth) listKeys(scope string) ([]apiKey, error) {
	var keys []apiKey
	err := a.db.Where("scope = ?", scope).Order("id").Find(&keys).Error
	return keys, err
}

// createKey returns the new key and its id; only its hash is stored
func (a *Auth) createKey(scope, name string) (string, uint, error) {
	key := keyPrefix[scope] + randomHex(32)
	row := apiKey{Name: name, Hash: hashKey(key), Scope: scope}
	err := a.db.Create(&row).Error
	return key, row.ID, err
}

// deleteKey removes a key by id, whatever its scope
func (a *Auth) deleteKey(id uint) {
	if err := a.db.Delete(&apiKey{}, id).Error; err != nil {
		log.Error("could not delete a key", "key", id, "err", err)
	}
}

func (a *Auth) revokeKey(scope, rawID string) error {
	id, err := strconv.ParseUint(rawID, 10, 64)
	if err != nil {
		return errors.New("invalid id")
	}
	return a.db.Where("scope = ?", scope).Delete(&apiKey{}, id).Error
}

func (a *Auth) validSession(r *http.Request) bool {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return false
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	return time.Now().Before(a.sessions[c.Value])
}

// Middleware rejects anything that is not authenticated
func (a *Auth) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := path.Clean("/" + r.URL.Path) // the router cleans the path too, check the same one
		scope := keyScope(p)
		if under(p, publicPaths) {
			next.ServeHTTP(w, r)
			return
		}
		if a.validSession(r) {
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), viaSession, true)))
			return
		}
		if id, ok := a.lookupKey(apiKeyFrom(r), scope); ok {
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), keyIDCtx, id)))
			return
		}
		switch {
		case scope == scopeIntegration: // an integration is known by its key only, never public
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		case !a.apiAuth.Load() && under(p, apiPaths):
			next.ServeHTTP(w, r)
		case under(p, apiPaths):
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		default:
			http.Redirect(w, r, "/login", http.StatusSeeOther)
		}
	})
}

// RequireSession makes sure that only a signed in user changes settings, never a key
func (a *Auth) RequireSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ok, _ := r.Context().Value(viaSession).(bool); !ok {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

//go:embed auth.html
var authPages string

var pages = template.Must(template.New("").Parse(authPages))

func render(w http.ResponseWriter, status int, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := pages.ExecuteTemplate(w, name, data); err != nil {
		log.Error("could not render page", "page", name, "err", err)
	}
}

// flash is a notification shown once, at the bottom right of a page
type flash struct {
	Msg   string
	Error bool
}

// doneFlashes are the notifications a redirect asks for with ?done=<code>.
// Codes only: a link cannot make a page display text of its choice.
var doneFlashes = map[string]string{
	"signed-out":      "Signed out.",
	"key-revoked":     "API key revoked.",
	"mcp-key-revoked": "MCP key revoked.",
	"api-auth-on":     "API authentication enabled.",
	"api-auth-off":    "API authentication disabled: the API is now public.",
	"mcp-on":          "MCP server enabled.",
	"mcp-off":         "MCP server disabled.",

	"integration-deleted":    "Integration deleted. Its key no longer works, the results it brought stay.",
	"sync-requested":         "Sync requested: the integration starts it within seconds.",
	"sync-requested-offline": "Sync requested: the integration is offline, it starts the sync when it reconnects.",
	"scan-cancelled":         "Scan cancelled: it hands out no more URLs, the pages already open finish.",
	"scan-already-done":      "This scan was already done.",
}

func flashFrom(r *http.Request) flash {
	return flash{Msg: doneFlashes[r.URL.Query().Get("done")]}
}

// redirectDone redirects after an action, with its notification code
func redirectDone(w http.ResponseWriter, r *http.Request, path, code, anchor string) {
	http.Redirect(w, r, path+"?done="+code+anchor, http.StatusSeeOther)
}

type loginPage struct {
	Error string
	Flash flash
}

// LoginPage shows the login form
func (a *Auth) LoginPage(w http.ResponseWriter, r *http.Request) {
	render(w, http.StatusOK, "login", loginPage{Flash: flashFrom(r)})
}

// Login checks credentials and opens a session
func (a *Auth) Login(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)

	a.loginMu.Lock()
	defer a.loginMu.Unlock()

	passOK := a.checkPassword(r.PostFormValue("password"))
	if !passOK || r.PostFormValue("username") != a.user {
		time.Sleep(time.Second)
		render(w, http.StatusUnauthorized, "login", loginPage{Error: "Invalid credentials", Flash: flash{"Invalid credentials.", true}})
		return
	}

	id := randomHex(32)
	a.mu.Lock()
	for s, exp := range a.sessions {
		if time.Now().After(exp) {
			delete(a.sessions, s)
		}
	}
	a.sessions[id] = time.Now().Add(sessionTTL)
	a.mu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: id, Path: "/", MaxAge: int(sessionTTL.Seconds()),
		HttpOnly: true, Secure: isHTTPS(r), SameSite: http.SameSiteStrictMode,
	})
	http.Redirect(w, r, "/?done=signed-in", http.StatusSeeOther) // the web UI shows the notification
}

// isHTTPS tells whether the browser reached us over HTTPS, directly or through
// a TLS reverse proxy that sets X-Forwarded-Proto. Secure cookies need it.
func isHTTPS(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

// Logout drops the session
func (a *Auth) Logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		a.mu.Lock()
		delete(a.sessions, c.Value)
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Path: "/", MaxAge: -1})
	redirectDone(w, r, "/login", "signed-out", "")
}

// keysBlock is the data of the "keys" template, shared by the API and MCP keys
type keysBlock struct {
	Keys   []apiKey
	NewKey string
	Action string // create URL, revoke is Action + "/revoke"
}

// settingsPage is the data of the settings page
type settingsPage struct {
	User       string
	EnvManaged bool
	APIAuth    bool
	Keys       keysBlock
	Error      string // password form error
	Flash      flash
}

func (a *Auth) renderSettings(w http.ResponseWriter, status int, page settingsPage) {
	page.User, page.EnvManaged, page.APIAuth = a.user, a.envManaged, a.apiAuth.Load()
	var err error
	page.Keys.Action = "/settings/keys"
	if page.Keys.Keys, err = a.listKeys(scopeAPI); err != nil {
		log.Error("could not read keys", "err", err)
		http.Error(w, "could not read keys", http.StatusInternalServerError)
		return
	}
	render(w, status, "settings", page)
}

// Settings shows the account, API keys and API access settings
func (a *Auth) Settings(w http.ResponseWriter, r *http.Request) {
	a.renderSettings(w, http.StatusOK, settingsPage{Flash: flashFrom(r)})
}

// ChangePassword updates the stored password and closes the other sessions
func (a *Auth) ChangePassword(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	fail := func(status int, problem string) {
		a.renderSettings(w, status, settingsPage{Error: problem, Flash: flash{problem, true}})
	}

	if a.envManaged {
		fail(http.StatusConflict, "The password is managed by GOWITNESS_PASSWORD_HASH.")
		return
	}

	a.loginMu.Lock()
	defer a.loginMu.Unlock()

	password := r.PostFormValue("new")
	switch {
	case !a.checkPassword(r.PostFormValue("current")):
		time.Sleep(time.Second)
		fail(http.StatusForbidden, "Current password is incorrect.")
	case len(password) < minPassword || len(password) > maxPassword:
		fail(http.StatusBadRequest, fmt.Sprintf("The new password must be %d to %d characters long.", minPassword, maxPassword))
	case password != r.PostFormValue("confirm"):
		fail(http.StatusBadRequest, "The two new passwords do not match.")
	default:
		if err := a.storePassword(password); err != nil {
			log.Error("could not save password", "err", err)
			fail(http.StatusInternalServerError, "Could not save the password.")
			return
		}
		current, _ := r.Cookie(sessionCookie) // always set here, see RequireSession
		a.mu.Lock()
		for id := range a.sessions {
			if id != current.Value {
				delete(a.sessions, id)
			}
		}
		a.mu.Unlock()
		a.renderSettings(w, http.StatusOK, settingsPage{Flash: flash{Msg: "Password updated. Your other sessions are signed out."}})
	}
}

// CreateKey creates an API key
func (a *Auth) CreateKey(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	key, _, err := a.createKey(scopeAPI, r.PostFormValue("name"))
	if err != nil {
		log.Error("could not save key", "err", err)
		http.Error(w, "could not save key", http.StatusInternalServerError)
		return
	}
	a.renderSettings(w, http.StatusOK, settingsPage{Keys: keysBlock{NewKey: key},
		Flash: flash{Msg: "API key created. Copy it now, it will not be shown again."}})
}

// RevokeKey deletes an API key
func (a *Auth) RevokeKey(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	if err := a.revokeKey(scopeAPI, r.PostFormValue("id")); err != nil {
		log.Error("could not revoke key", "err", err)
		http.Error(w, "could not revoke key", http.StatusBadRequest)
		return
	}
	redirectDone(w, r, "/settings", "key-revoked", "#keys")
}

// SetAPIAuth turns authentication on the API on or off
func (a *Auth) SetAPIAuth(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxFormBytes)
	var enabled bool
	switch r.PostFormValue("state") {
	case "on":
		enabled = true
	case "off":
	default:
		http.Error(w, "invalid state", http.StatusBadRequest)
		return
	}
	if err := a.db.Save(&authSettings{ID: 1, APIAuth: enabled}).Error; err != nil {
		log.Error("could not save settings", "err", err)
		http.Error(w, "could not save settings", http.StatusInternalServerError)
		return
	}
	a.apiAuth.Store(enabled)
	log.Warn("API authentication changed", "enabled", enabled)
	if enabled {
		redirectDone(w, r, "/settings", "api-auth-on", "#api")
	} else {
		redirectDone(w, r, "/settings", "api-auth-off", "#api")
	}
}
