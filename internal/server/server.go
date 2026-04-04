package server

import (
	"context"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/eliminyro/secretctl/internal/auth"
	"github.com/eliminyro/secretctl/internal/store"
)

// AuthConfig configures authentication for the server.
type AuthConfig struct {
	Token    string
	OIDCIss  string
	OIDCAddr string // OIDC client ID (audience)
}

// Server wraps the HTTP server and its dependencies.
type Server struct {
	store  store.Store
	router chi.Router
	http   *http.Server
}

// New creates a Server with the given store and optional auth config.
func New(s store.Store, authCfg ...AuthConfig) *Server {
	srv := &Server{store: s}
	var ac AuthConfig
	if len(authCfg) > 0 {
		ac = authCfg[0]
	}
	srv.router = srv.buildRouter(ac)
	return srv
}

func (s *Server) buildRouter(ac AuthConfig) chi.Router {
	r := chi.NewRouter()
	r.Use(middleware.Recoverer)
	r.Use(middleware.RequestID)

	// Health is always unauthenticated
	r.Get("/health", s.handleHealth)

	// Build auth middleware if configured
	var authMW *auth.Middleware
	if ac.Token != "" || ac.OIDCIss != "" {
		var oidcCfg *auth.OIDCConfig
		if ac.OIDCIss != "" {
			oidcCfg = &auth.OIDCConfig{
				Issuer:   ac.OIDCIss,
				ClientID: ac.OIDCAddr,
			}
		}
		authMW = auth.NewMiddleware(ac.Token, oidcCfg)
	}

	r.Route("/api/v1", func(r chi.Router) {
		if authMW != nil {
			r.Use(authMW.Wrap)
		}
		r.Get("/secrets", s.handleListSecrets)
		r.Get("/secrets/{name}", s.handleGetSecret)
		r.Put("/secrets/{name}", s.handlePutSecret)
		r.Delete("/secrets/{name}", s.handleDeleteSecret)
		r.Get("/secrets/{name}/history", s.handleSecretHistory)
		r.Post("/secrets/{name}/touch", s.handleTouchSecret)
	})

	return r
}

// Handler returns the http.Handler (useful for testing).
func (s *Server) Handler() http.Handler {
	return s.router
}

// ListenAndServe starts listening on addr. It blocks until the server is shut down.
func (s *Server) ListenAndServe(addr string) error {
	s.http = &http.Server{
		Addr:         addr,
		Handler:      s.router,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	}
	return s.http.ListenAndServe()
}

// Serve accepts connections on the given listener.
func (s *Server) Serve(ln net.Listener) error {
	s.http = &http.Server{
		Handler:      s.router,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	}
	return s.http.Serve(ln)
}

// Shutdown gracefully shuts down the server.
func (s *Server) Shutdown(ctx context.Context) error {
	if s.http == nil {
		return nil
	}
	log.Println("shutting down server...")
	return s.http.Shutdown(ctx)
}
