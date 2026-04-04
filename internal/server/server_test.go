package server

import (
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
	srv := New(s)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}

	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ln) }()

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
	if err := srv.Shutdown(t.Context()); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
}

func TestHandlerNotNil(t *testing.T) {
	s := newTestStore(t)
	srv := New(s)
	if srv.Handler() == nil {
		t.Error("Handler() returned nil")
	}
}
