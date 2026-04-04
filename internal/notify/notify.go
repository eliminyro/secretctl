// Package notify provides event notification dispatch to multiple backends.
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// Event types.
const (
	RotationSuccess = "rotation.success"
	RotationFailure = "rotation.failure"
	SecretExpiring  = "secret.expiring"
	SecretCreated   = "secret.created"
	SecretDeleted   = "secret.deleted"
)

// Event represents a notification event.
type Event struct {
	Type       string            `json:"type"`
	SecretName string            `json:"secret_name"`
	Message    string            `json:"message"`
	Timestamp  time.Time         `json:"timestamp"`
	Meta       map[string]string `json:"meta,omitempty"`
}

// Notifier sends events to a specific backend.
type Notifier interface {
	Send(ctx context.Context, event Event) error
	Name() string
}

// ErrorCallback is called when a notifier fails during async dispatch.
type ErrorCallback func(notifierName string, err error)

// Dispatcher fans out events to registered notifiers.
type Dispatcher struct {
	mu        sync.RWMutex
	notifiers []Notifier
	onError   ErrorCallback
}

// NewDispatcher creates a new Dispatcher. An optional ErrorCallback can be
// provided; if nil, errors are silently discarded.
func NewDispatcher(onError ErrorCallback) *Dispatcher {
	return &Dispatcher{onError: onError}
}

// Register adds a notifier to the dispatcher.
func (d *Dispatcher) Register(n Notifier) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.notifiers = append(d.notifiers, n)
}

// Dispatch sends the event to all registered notifiers synchronously.
// Errors are collected and returned; delivery is best-effort (all notifiers
// are attempted even if some fail).
func (d *Dispatcher) Dispatch(ctx context.Context, event Event) []error {
	d.mu.RLock()
	notifiers := make([]Notifier, len(d.notifiers))
	copy(notifiers, d.notifiers)
	d.mu.RUnlock()

	var errs []error
	for _, n := range notifiers {
		if err := n.Send(ctx, event); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", n.Name(), err))
			if d.onError != nil {
				d.onError(n.Name(), err)
			}
		}
	}
	return errs
}

// DispatchAsync sends the event to all registered notifiers in background
// goroutines. Errors are reported via the ErrorCallback (if set).
func (d *Dispatcher) DispatchAsync(event Event) {
	d.mu.RLock()
	notifiers := make([]Notifier, len(d.notifiers))
	copy(notifiers, d.notifiers)
	d.mu.RUnlock()

	for _, n := range notifiers {
		go func(n Notifier) {
			if err := n.Send(context.Background(), event); err != nil {
				if d.onError != nil {
					d.onError(n.Name(), err)
				}
			}
		}(n)
	}
}

// ---------------------------------------------------------------------------
// WebhookNotifier
// ---------------------------------------------------------------------------

// WebhookNotifier POSTs event JSON to a URL.
type WebhookNotifier struct {
	url    string
	client *http.Client
}

// NewWebhookNotifier creates a WebhookNotifier targeting the given URL.
// If client is nil, http.DefaultClient is used.
func NewWebhookNotifier(url string, client *http.Client) *WebhookNotifier {
	if client == nil {
		client = http.DefaultClient
	}
	return &WebhookNotifier{url: url, client: client}
}

func (w *WebhookNotifier) Name() string { return "webhook" }

func (w *WebhookNotifier) Send(ctx context.Context, event Event) error {
	body, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("marshal event: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := w.client.Do(req)
	if err != nil {
		return fmt.Errorf("post webhook: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned status %d", resp.StatusCode)
	}
	return nil
}

// ---------------------------------------------------------------------------
// TelegramNotifier
// ---------------------------------------------------------------------------

// TelegramNotifier sends events to a Telegram chat via the Bot API.
type TelegramNotifier struct {
	apiBase string // e.g. "https://api.telegram.org"
	token   string
	chatID  string
	client  *http.Client
}

// NewTelegramNotifier creates a TelegramNotifier. apiBase can be overridden
// for testing; pass "" to use the default Telegram API.
func NewTelegramNotifier(token, chatID string, client *http.Client, apiBase string) *TelegramNotifier {
	if client == nil {
		client = http.DefaultClient
	}
	if apiBase == "" {
		apiBase = "https://api.telegram.org"
	}
	return &TelegramNotifier{
		apiBase: apiBase,
		token:   token,
		chatID:  chatID,
		client:  client,
	}
}

func (t *TelegramNotifier) Name() string { return "telegram" }

func (t *TelegramNotifier) Send(ctx context.Context, event Event) error {
	text := fmt.Sprintf("[%s] %s\n%s", event.Type, event.SecretName, event.Message)
	payload := map[string]string{
		"chat_id": t.chatID,
		"text":    text,
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal payload: %w", err)
	}

	url := fmt.Sprintf("%s/bot%s/sendMessage", t.apiBase, t.token)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := t.client.Do(req)
	if err != nil {
		return fmt.Errorf("post telegram: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 300 {
		return fmt.Errorf("telegram returned status %d", resp.StatusCode)
	}
	return nil
}

// ---------------------------------------------------------------------------
// SlackNotifier
// ---------------------------------------------------------------------------

// SlackNotifier POSTs events to a Slack incoming webhook URL.
type SlackNotifier struct {
	webhookURL string
	client     *http.Client
}

// NewSlackNotifier creates a SlackNotifier targeting the given webhook URL.
func NewSlackNotifier(webhookURL string, client *http.Client) *SlackNotifier {
	if client == nil {
		client = http.DefaultClient
	}
	return &SlackNotifier{webhookURL: webhookURL, client: client}
}

func (s *SlackNotifier) Name() string { return "slack" }

func (s *SlackNotifier) Send(ctx context.Context, event Event) error {
	text := fmt.Sprintf("*[%s]* %s\n%s", event.Type, event.SecretName, event.Message)
	payload := map[string]string{"text": text}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.webhookURL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("post slack: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode >= 300 {
		return fmt.Errorf("slack returned status %d", resp.StatusCode)
	}
	return nil
}
