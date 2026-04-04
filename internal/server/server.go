package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/eliminyro/secretctl/internal/store"
)

// Config holds HTTP server configuration.
type Config struct {
	Addr            string
	ReadTimeout     time.Duration
	WriteTimeout    time.Duration
	IdleTimeout     time.Duration
	ShutdownTimeout time.Duration
}

// Server is a lifecycle-aware HTTP server with graceful shutdown support.
type Server struct {
	cfg           Config
	http          *http.Server
	logger        *slog.Logger
	shutdownHooks []func(context.Context) error
	mu            sync.Mutex

	// store is only set via NewTestServer for test seeding; not used at runtime.
	store store.Store
}

// New creates a Server with the given config and logger.
func New(cfg Config, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	return &Server{
		cfg:    cfg,
		logger: logger,
	}
}

// OnShutdown registers a cleanup function executed in LIFO order on shutdown.
func (s *Server) OnShutdown(fn func(context.Context) error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.shutdownHooks = append(s.shutdownHooks, fn)
}

// SetHandler sets the HTTP handler (call after building router).
func (s *Server) SetHandler(h http.Handler) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.http != nil {
		s.http.Handler = h
	} else {
		s.http = &http.Server{
			Addr:         s.cfg.Addr,
			Handler:      h,
			ReadTimeout:  s.cfg.ReadTimeout,
			WriteTimeout: s.cfg.WriteTimeout,
			IdleTimeout:  s.cfg.IdleTimeout,
		}
	}
}

// Handler returns the current HTTP handler (useful for testing).
func (s *Server) Handler() http.Handler {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.http != nil {
		return s.http.Handler
	}
	return nil
}

// Run starts the server and blocks until shutdown signal or context cancellation.
// It handles SIGINT/SIGTERM and executes shutdown hooks with the configured timeout.
func (s *Server) Run(ctx context.Context) error {
	s.mu.Lock()
	if s.http == nil {
		s.mu.Unlock()
		return errors.New("server: handler not set, call SetHandler before Run")
	}
	s.mu.Unlock()

	// Listen for OS signals
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		s.logger.Info("server starting", "addr", s.cfg.Addr)
		if err := s.http.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		s.logger.Info("received shutdown signal")
	}

	return s.shutdown()
}

func (s *Server) shutdown() error {
	timeout := s.cfg.ShutdownTimeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	// Shutdown HTTP server first
	s.logger.Info("shutting down HTTP server", "timeout", timeout)
	if err := s.http.Shutdown(ctx); err != nil {
		s.logger.Error("HTTP shutdown error", "error", err)
	}

	// Execute shutdown hooks in LIFO order
	s.mu.Lock()
	hooks := make([]func(context.Context) error, len(s.shutdownHooks))
	copy(hooks, s.shutdownHooks)
	s.mu.Unlock()

	var firstErr error
	for i := len(hooks) - 1; i >= 0; i-- {
		if err := hooks[i](ctx); err != nil {
			s.logger.Error("shutdown hook error", "error", err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}

	s.logger.Info("server stopped")
	return firstErr
}

// NewTestServer creates a Server suitable for testing with BuildRouter's simple path.
// It accepts a store and optional auth config, builds the router internally,
// and returns a Server whose Handler() can be used with httptest.
func NewTestServer(st store.Store, authToken string) *Server {
	logger := NewLogger("error", "text")
	srv := New(Config{}, logger)

	router := BuildRouter(RouterConfig{
		Store:     st,
		Logger:    logger,
		AuthToken: authToken,
	})
	srv.SetHandler(router)

	// Expose store for test seeding
	srv.store = st
	return srv
}
