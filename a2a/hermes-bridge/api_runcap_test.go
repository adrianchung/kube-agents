package hermesbridge

import (
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	lib "github.com/gke-labs/kube-agents/a2a/lib"
)

// runCapRefusal answers as Hermes's API server does when its
// concurrent-run cap is full (gateway/platforms/api_server.py
// _concurrency_limited_response): before it reads the body.
func runCapRefusal(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "1")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = io.WriteString(w, `{"error":{"message":"Too many concurrent runs (max 10)","type":"rate_limit_error","code":"rate_limit_exceeded"}}`)
}

// A turn refused at the run cap is sent again, with the same session and
// Idempotency-Key, until a slot frees: the user's task completes instead of
// failing on the first refusal while a boot burst holds the slots (#3724).
func TestAPI_RunCapRefusalIsSentAgainUntilASlotFrees(t *testing.T) {
	_, url := startServer(t)
	var refused atomic.Int32
	stub := newAPIStub(t, func(w http.ResponseWriter, _ *http.Request, c apiCall) {
		if refused.Add(1) <= 2 {
			runCapRefusal(w)
			return
		}
		writeCompletion(w, c.sessionID, "answer to "+c.prompt)
	})
	startAPIBridge(t, url, stub, nil)
	c := gatewayClient(t, url)

	submitIn(t, c, "task-capped", "ctx-capped", "is the fleet healthy")
	task := waitTerminal(t, c, "task-capped")
	if task.State != lib.StateCompleted {
		t.Fatalf("state = %s (%s), want completed", task.State, terminalReason(t, task))
	}
	if got := task.Artifact(lib.ArtifactResult).Parts[0].Text; got != "answer to is the fleet healthy" {
		t.Fatalf("result = %q, want the completion's text", got)
	}
	calls := stub.seen()
	if len(calls) != 3 {
		t.Fatalf("requests = %d, want 2 refused and 1 answered", len(calls))
	}
	for i, call := range calls {
		if call.idempotency != "task-capped" || call.sessionID != "a2a-ctx-capped" || call.prompt != "is the fleet healthy" {
			t.Errorf("request %d = %+v, want the same turn resent", i, call)
		}
	}
}

// Past the retry window the refusal ends the task as before: failed,
// hermes-rate-limited, the server's status and body named.
func TestAPI_RunCapRefusalPastTheWindowIsNamed(t *testing.T) {
	_, url := startServer(t)
	stub := newAPIStub(t, func(w http.ResponseWriter, _ *http.Request, _ apiCall) { runCapRefusal(w) })
	startAPIBridge(t, url, stub, func(cfg *Config) { cfg.APIRunCapRetry = 2500 * time.Millisecond })
	c := gatewayClient(t, url)

	submitIn(t, c, "task-full", "ctx-full", "doomed")
	task := waitTerminal(t, c, "task-full")
	want := "reason: hermes-rate-limited - HTTP 429; session: a2a-ctx-full; body tail: "
	if reason := terminalReason(t, task); task.State != lib.StateFailed || !strings.HasPrefix(reason, want) {
		t.Fatalf("state = %s reason = %q, want failed with prefix %q", task.State, reason, want)
	}
	// Waits of 1s and 2s fit in 2.5s with the first attempt; a third would not.
	if n := len(stub.seen()); n != 2 {
		t.Fatalf("requests = %d, want 2 inside the window", n)
	}
}

// A cancel during the wait ends the task canceled and sends nothing more.
func TestAPI_CancelWhileTheRunCapRefusesIsCanceled(t *testing.T) {
	_, url := startServer(t)
	refusedOnce := make(chan struct{})
	var calls atomic.Int32
	stub := newAPIStub(t, func(w http.ResponseWriter, _ *http.Request, _ apiCall) {
		if calls.Add(1) == 1 {
			defer close(refusedOnce)
		}
		runCapRefusal(w)
	})
	startAPIBridge(t, url, stub, func(cfg *Config) { cfg.TaskDeadline = 5 * time.Minute })
	c := gatewayClient(t, url)

	origin := submitIn(t, c, "task-cap-cancel", "ctx-cap-cancel", "never mind")
	select {
	case <-refusedOnce:
	case <-time.After(10 * time.Second):
		t.Fatal("the turn was never sent")
	}
	publishCancel(t, c, origin)
	if task := waitTerminal(t, c, origin.TaskID); task.State != lib.StateCanceled {
		t.Fatalf("state = %s (%s), want canceled", task.State, terminalReason(t, task))
	}
	sent := calls.Load()
	time.Sleep(2 * apiRunCapRetryFirst)
	if got := calls.Load(); got != sent {
		t.Fatalf("requests went from %d to %d after the cancel", sent, got)
	}
}

// A deadline that ends the wait is named as the run cap's refusal, not as a
// turn that ran out of time: no turn ran.
func TestAPI_DeadlineWhileTheRunCapRefusesIsRateLimited(t *testing.T) {
	_, url := startServer(t)
	stub := newAPIStub(t, func(w http.ResponseWriter, _ *http.Request, _ apiCall) { runCapRefusal(w) })
	startAPIBridge(t, url, stub, func(cfg *Config) { cfg.TaskDeadline = 2 * time.Second })
	c := gatewayClient(t, url)

	submitIn(t, c, "task-cap-deadline", "ctx-cap-deadline", "anyone free")
	task := waitTerminal(t, c, "task-cap-deadline")
	reason := terminalReason(t, task)
	if task.State != lib.StateFailed ||
		!strings.HasPrefix(reason, "reason: hermes-rate-limited - the hermes API server refused the turn at its concurrent-run cap ") ||
		!strings.Contains(reason, "context deadline exceeded; no turn ran") {
		t.Fatalf("state = %s reason = %q, want failed hermes-rate-limited naming the deadline and that no turn ran", task.State, reason)
	}
}

// A provider's rate limit is not the run cap: the turn ran and failed, so
// it is not sent again.
func TestAPI_ProviderRateLimitIsNotSentAgain(t *testing.T) {
	for _, tc := range []struct {
		name   string
		handle func(w http.ResponseWriter, _ *http.Request, _ apiCall)
	}{
		{"turn gave up on the provider", func(w http.ResponseWriter, _ *http.Request, _ apiCall) {
			w.Header().Set("X-Hermes-Failure-Reason", "rate_limit")
			_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"Rate limited."},"finish_reason":"error"}],`+
				`"hermes":{"completed":false,"partial":false,"failed":true,"error":"HTTP 429","error_code":"agent_error"}}`)
		}},
		{"billing failure with no text", func(w http.ResponseWriter, _ *http.Request, _ apiCall) {
			w.Header().Set("X-Hermes-Failure-Reason", "billing")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = io.WriteString(w, `{"error":{"message":"credits exhausted","code":"agent_incomplete"}}`)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, url := startServer(t)
			stub := newAPIStub(t, tc.handle)
			startAPIBridge(t, url, stub, nil)
			c := gatewayClient(t, url)
			submitIn(t, c, "task-provider", "ctx-provider", "busy provider")
			task := waitTerminal(t, c, "task-provider")
			if reason := terminalReason(t, task); task.State != lib.StateFailed || !strings.HasPrefix(reason, "reason: hermes-rate-limited - HTTP ") {
				t.Fatalf("state = %s reason = %q, want failed hermes-rate-limited", task.State, reason)
			}
			if n := len(stub.seen()); n != 1 {
				t.Fatalf("requests = %d, want 1", n)
			}
		})
	}
}

func TestRunCapRetryWait(t *testing.T) {
	for _, tc := range []struct {
		retryAfter string
		refusals   int
		want       time.Duration
	}{
		{"", 0, time.Second},
		{"", 1, 2 * time.Second},
		{"", 2, 4 * time.Second},
		{"", 3, 5 * time.Second},
		{"", 40, 5 * time.Second},
		{"1", 0, time.Second},
		{"1", 3, 5 * time.Second},
		{"0", 0, time.Second},
		{" 12 ", 0, 12 * time.Second},
		{"600", 0, 30 * time.Second},
		{"-3", 0, time.Second},
		{"soon", 2, 4 * time.Second},
		{"Wed, 21 Oct 2026 07:28:00 GMT", 0, time.Second},
	} {
		if got := runCapRetryWait(tc.retryAfter, tc.refusals); got != tc.want {
			t.Errorf("runCapRetryWait(%q, %d) = %s, want %s", tc.retryAfter, tc.refusals, got, tc.want)
		}
	}
}
