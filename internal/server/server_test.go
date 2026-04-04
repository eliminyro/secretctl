package server

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/eliminyro/secretctl/internal/store/sqlitestore"
)

func newTestStore(t *testing.T) *sqlitestore.Store {
	t.Helper()
	dir := t.TempDir()
	s, err := sqlitestore.New(dir+"/test.db", "")
	if err != nil {
		t.Fatalf("creating test store: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func TestServerStartStop(t *testing.T) {
	s := newTestStore(t)
	logger := NewLogger("error", "text")

	srv := New(Config{
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 30 * time.Second,
		IdleTimeout:  60 * time.Second,
	}, logger)

	router := BuildRouter(RouterConfig{
		Store:  s,
		Logger: logger,
	})
	srv.SetHandler(router)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	errCh := make(chan error, 1)
	go func() {
		srv.http.Addr = ln.Addr().String()
		errCh <- srv.http.Serve(ln)
	}()

	// Give the server a moment to start
	time.Sleep(20 * time.Millisecond)

	resp, err := http.Get("http://" + ln.Addr().String() + "/health")
	if err != nil {
		t.Fatalf("health check: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}

	// Shutdown
	if err := srv.http.Shutdown(t.Context()); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
}

func TestHandlerNotNil(t *testing.T) {
	s := newTestStore(t)
	srv := NewTestServer(s, "")
	if srv.Handler() == nil {
		t.Error("Handler() returned nil")
	}
}

func TestNewLoggerLevels(t *testing.T) {
	tests := []struct {
		input string
		want  slog.Level
	}{
		{"debug", slog.LevelDebug},
		{"info", slog.LevelInfo},
		{"warn", slog.LevelWarn},
		{"error", slog.LevelError},
		{"", slog.LevelInfo},
		{"unknown", slog.LevelInfo},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := ParseLogLevel(tt.input)
			if got != tt.want {
				t.Errorf("ParseLogLevel(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}

func TestRunWithoutHandler(t *testing.T) {
	srv := New(Config{}, nil)
	err := srv.Run(context.Background())
	if err == nil {
		t.Error("expected error when running without handler")
	}
}
