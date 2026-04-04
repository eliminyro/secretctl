package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func sampleEvent() Event {
	return Event{
		Type:       RotationSuccess,
		SecretName: "db/password",
		Message:    "rotated successfully",
		Timestamp:  time.Date(2026, 4, 2, 12, 0, 0, 0, time.UTC),
		Meta:       map[string]string{"env": "prod"},
	}
}

// ---------------------------------------------------------------------------
// Event struct tests
// ---------------------------------------------------------------------------

func TestEventTypes(t *testing.T) {
	types := []string{
		RotationSuccess, RotationFailure,
		SecretExpiring, SecretCreated, SecretDeleted,
	}
	for _, tt := range types {
		if tt == "" {
			t.Errorf("event type constant is empty")
		}
	}
}

func TestEventJSON(t *testing.T) {
	ev := sampleEvent()
	data, err := json.Marshal(ev)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var got Event
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if got.Type != ev.Type || got.SecretName != ev.SecretName || got.Message != ev.Message {
		t.Errorf("round-trip mismatch: got %+v", got)
	}
	if got.Meta["env"] != "prod" {
		t.Errorf("meta not preserved")
	}
}

// ---------------------------------------------------------------------------
// WebhookNotifier tests
// ---------------------------------------------------------------------------

func TestWebhookNotifier_Success(t *testing.T) {
	var received Event
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("expected application/json, got %s", ct)
		}
		if err := json.NewDecoder(r.Body).Decode(&received); err != nil {
			t.Errorf("decode body: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	n := NewWebhookNotifier(srv.URL, srv.Client())
	if n.Name() != "webhook" {
		t.Errorf("expected name webhook, got %s", n.Name())
	}

	ev := sampleEvent()
	if err := n.Send(context.Background(), ev); err != nil {
		t.Fatalf("send: %v", err)
	}
	if received.Type != ev.Type {
		t.Errorf("event type mismatch")
	}
	if received.SecretName != ev.SecretName {
		t.Errorf("secret name mismatch")
	}
}

func TestWebhookNotifier_HTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	n := NewWebhookNotifier(srv.URL, srv.Client())
	err := n.Send(context.Background(), sampleEvent())
	if err == nil {
		t.Fatal("expected error for 500 response")
	}
}

func TestWebhookNotifier_Timeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(500 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client := &http.Client{Timeout: 20 * time.Millisecond}
	n := NewWebhookNotifier(srv.URL, client)
	err := n.Send(context.Background(), sampleEvent())
	if err == nil {
		t.Fatal("expected timeout error")
	}
}

// ---------------------------------------------------------------------------
// TelegramNotifier tests
// ---------------------------------------------------------------------------

func TestTelegramNotifier_Success(t *testing.T) {
	var payload map[string]string
	var requestPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestPath = r.URL.Path
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode: %v", err)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	n := NewTelegramNotifier("test-token", "12345", srv.Client(), srv.URL)
	if n.Name() != "telegram" {
		t.Errorf("expected name telegram, got %s", n.Name())
	}

	if err := n.Send(context.Background(), sampleEvent()); err != nil {
		t.Fatalf("send: %v", err)
	}

	if requestPath != "/bottest-token/sendMessage" {
		t.Errorf("unexpected path: %s", requestPath)
	}
	if payload["chat_id"] != "12345" {
		t.Errorf("unexpected chat_id: %s", payload["chat_id"])
	}
	if payload["text"] == "" {
		t.Error("text is empty")
	}
}

func TestTelegramNotifier_HTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()

	n := NewTelegramNotifier("bad-token", "12345", srv.Client(), srv.URL)
	err := n.Send(context.Background(), sampleEvent())
	if err == nil {
		t.Fatal("expected error for 403")
	}
}

func TestTelegramNotifier_Timeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(500 * time.Millisecond)
	}))
	defer srv.Close()

	client := &http.Client{Timeout: 20 * time.Millisecond}
	n := NewTelegramNotifier("tok", "123", client, srv.URL)
	err := n.Send(context.Background(), sampleEvent())
	if err == nil {
		t.Fatal("expected timeout error")
	}
}

// ---------------------------------------------------------------------------
// SlackNotifier tests
// ---------------------------------------------------------------------------

func TestSlackNotifier_Success(t *testing.T) {
	var payload map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("expected POST, got %s", r.Method)
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode: %v", err)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	n := NewSlackNotifier(srv.URL, srv.Client())
	if n.Name() != "slack" {
		t.Errorf("expected name slack, got %s", n.Name())
	}

	if err := n.Send(context.Background(), sampleEvent()); err != nil {
		t.Fatalf("send: %v", err)
	}
	if payload["text"] == "" {
		t.Error("text is empty")
	}
}

func TestSlackNotifier_HTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()

	n := NewSlackNotifier(srv.URL, srv.Client())
	err := n.Send(context.Background(), sampleEvent())
	if err == nil {
		t.Fatal("expected error for 400")
	}
}

func TestSlackNotifier_Timeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(500 * time.Millisecond)
	}))
	defer srv.Close()

	client := &http.Client{Timeout: 20 * time.Millisecond}
	n := NewSlackNotifier(srv.URL, client)
	err := n.Send(context.Background(), sampleEvent())
	if err == nil {
		t.Fatal("expected timeout error")
	}
}

// ---------------------------------------------------------------------------
// Dispatcher tests
// ---------------------------------------------------------------------------

func TestDispatcher_Dispatch_AllSuccess(t *testing.T) {
	var count int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&count, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	d := NewDispatcher(nil)
	d.Register(NewWebhookNotifier(srv.URL, srv.Client()))
	d.Register(NewSlackNotifier(srv.URL, srv.Client()))

	errs := d.Dispatch(context.Background(), sampleEvent())
	if len(errs) != 0 {
		t.Errorf("expected no errors, got %v", errs)
	}
	if atomic.LoadInt32(&count) != 2 {
		t.Errorf("expected 2 calls, got %d", count)
	}
}

func TestDispatcher_Dispatch_PartialFailure(t *testing.T) {
	callNum := int32(0)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := atomic.AddInt32(&callNum, 1)
		if n == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	var callbackCalled int32
	d := NewDispatcher(func(name string, err error) {
		atomic.AddInt32(&callbackCalled, 1)
	})
	d.Register(NewWebhookNotifier(srv.URL, srv.Client()))
	d.Register(NewSlackNotifier(srv.URL, srv.Client()))

	errs := d.Dispatch(context.Background(), sampleEvent())
	if len(errs) != 1 {
		t.Errorf("expected 1 error, got %d", len(errs))
	}
	// Both notifiers should have been attempted.
	if atomic.LoadInt32(&callNum) != 2 {
		t.Errorf("expected 2 calls, got %d", callNum)
	}
	if atomic.LoadInt32(&callbackCalled) != 1 {
		t.Errorf("expected callback called once, got %d", callbackCalled)
	}
}

func TestDispatcher_Dispatch_ContextCancelled(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(500 * time.Millisecond)
	}))
	defer srv.Close()

	d := NewDispatcher(nil)
	d.Register(NewWebhookNotifier(srv.URL, srv.Client()))

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	errs := d.Dispatch(ctx, sampleEvent())
	if len(errs) == 0 {
		t.Error("expected errors from cancelled context")
	}
}

func TestDispatcher_DispatchAsync(t *testing.T) {
	var count int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		atomic.AddInt32(&count, 1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	d := NewDispatcher(nil)
	d.Register(NewWebhookNotifier(srv.URL, srv.Client()))
	d.Register(NewSlackNotifier(srv.URL, srv.Client()))
	d.Register(NewTelegramNotifier("tok", "123", srv.Client(), srv.URL))

	d.DispatchAsync(sampleEvent())

	// Wait for goroutines to finish.
	deadline := time.After(5 * time.Second)
	for {
		select {
		case <-deadline:
			t.Fatalf("timed out waiting; count=%d", atomic.LoadInt32(&count))
		default:
			if atomic.LoadInt32(&count) == 3 {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}

func TestDispatcher_DispatchAsync_ErrorCallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	var mu sync.Mutex
	var errors []string
	d := NewDispatcher(func(name string, err error) {
		mu.Lock()
		errors = append(errors, name)
		mu.Unlock()
	})
	d.Register(NewWebhookNotifier(srv.URL, srv.Client()))
	d.Register(NewSlackNotifier(srv.URL, srv.Client()))

	d.DispatchAsync(sampleEvent())

	deadline := time.After(5 * time.Second)
	for {
		select {
		case <-deadline:
			t.Fatal("timed out waiting for error callbacks")
		default:
			mu.Lock()
			n := len(errors)
			mu.Unlock()
			if n == 2 {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
}

func TestDispatcher_NoNotifiers(t *testing.T) {
	d := NewDispatcher(nil)
	errs := d.Dispatch(context.Background(), sampleEvent())
	if len(errs) != 0 {
		t.Errorf("expected no errors with no notifiers, got %v", errs)
	}
}

func TestNewWebhookNotifier_DefaultClient(t *testing.T) {
	n := NewWebhookNotifier("http://example.com", nil)
	if n.client == nil {
		t.Error("expected default client")
	}
}

func TestNewTelegramNotifier_DefaultAPIBase(t *testing.T) {
	n := NewTelegramNotifier("tok", "123", nil, "")
	if n.apiBase != "https://api.telegram.org" {
		t.Errorf("unexpected apiBase: %s", n.apiBase)
	}
}
