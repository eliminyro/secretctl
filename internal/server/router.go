package server

import (
	"log/slog"

	"github.com/go-chi/chi/v5"
	chiMw "github.com/go-chi/chi/v5/middleware"

	"github.com/eliminyro/secretctl/internal/auth"
	"github.com/eliminyro/secretctl/internal/middleware"
	"github.com/eliminyro/secretctl/internal/provider"
	"github.com/eliminyro/secretctl/internal/server/woodpecker"
	"github.com/eliminyro/secretctl/internal/store"
)

// RouterConfig holds all dependencies needed to build the HTTP router.
type RouterConfig struct {
	Store        store.Store
	Logger       *slog.Logger
	AuthToken    string
	OIDCIssuer   string
	OIDCClientID string
	CORSOrigins  string
	RateLimitRPM int

	// Woodpecker secret-extension wiring. All three must be non-nil/non-empty
	// to enable /wp. The route mounts at the router root with only the
	// signature middleware in front of it — it deliberately bypasses
	// bearer-token / OIDC auth.
	WPProvider   provider.Provider
	WPVerifier   *woodpecker.Verifier
	WPPathPrefix string
}

// BuildRouter creates a chi.Router with all middleware and API routes wired.
func BuildRouter(cfg RouterConfig) chi.Router {
	r := chi.NewRouter()

	// Middleware ordering
	r.Use(middleware.RequestID)
	r.Use(middleware.SecurityHeaders)
	r.Use(middleware.NewRequestLogger(cfg.Logger))
	r.Use(chiMw.Recoverer)

	if cfg.CORSOrigins != "" {
		r.Use(middleware.CORS(cfg.CORSOrigins))
	}
	if cfg.RateLimitRPM > 0 {
		r.Use(middleware.NewRateLimiter(cfg.RateLimitRPM).Handler())
	}

	h := &handlers{
		store:  cfg.Store,
		logger: cfg.Logger,
	}

	// Health is always unauthenticated
	r.Get("/health", h.handleHealth)

	// Woodpecker secret extension: mounted BEFORE /api/v1 so it sits at the
	// router root, fronted only by the RFC 9421 signature middleware (no
	// bearer-token / OIDC auth).
	if cfg.WPProvider != nil && cfg.WPVerifier != nil && cfg.WPPathPrefix != "" {
		h.wpResolver = woodpecker.NewResolver(cfg.WPProvider, cfg.WPPathPrefix)
		r.With(cfg.WPVerifier.Middleware).Post("/wp", h.handleWoodpeckerExtension)
	}

	// Build auth middleware if configured
	var authMW *auth.Middleware
	if cfg.AuthToken != "" || cfg.OIDCIssuer != "" {
		var oidcCfg *auth.OIDCConfig
		if cfg.OIDCIssuer != "" {
			oidcCfg = &auth.OIDCConfig{
				Issuer:   cfg.OIDCIssuer,
				ClientID: cfg.OIDCClientID,
			}
		}
		authMW = auth.NewMiddleware(cfg.AuthToken, oidcCfg)
	}

	r.Route("/api/v1", func(r chi.Router) {
		if authMW != nil {
			r.Use(authMW.Wrap)
		}
		r.Get("/secrets", h.handleListSecrets)
		r.Get("/secrets/{name}", h.handleGetSecret)
		r.Put("/secrets/{name}", h.handlePutSecret)
		r.Delete("/secrets/{name}", h.handleDeleteSecret)
		r.Get("/secrets/{name}/history", h.handleSecretHistory)
		r.Post("/secrets/{name}/touch", h.handleTouchSecret)
	})

	return r
}
