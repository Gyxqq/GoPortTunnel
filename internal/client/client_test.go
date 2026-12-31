package client

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestBackoffScheduleAndJitterBounds(t *testing.T) {
	wantBase := []time.Duration{
		1 * time.Second,
		2 * time.Second,
		4 * time.Second,
		8 * time.Second,
		16 * time.Second,
		30 * time.Second,
		30 * time.Second,
		30 * time.Second,
	}
	for attempt, want := range wantBase {
		if got := backoffBase(attempt); got != want {
			t.Fatalf("backoffBase(%d) = %s, want %s", attempt, got, want)
		}
		for _, jitter := range []float64{0, 0.25, 0.5, 0.75, 1} {
			got := backoffDelay(attempt, jitter)
			minWant := time.Duration(float64(want) * 0.8)
			if got < minWant || got > want {
				t.Fatalf("backoffDelay(%d, %.2f) = %s, want within [%s, %s]", attempt, jitter, got, minWant, want)
			}
			if got > maxBackoff {
				t.Fatalf("backoffDelay(%d, %.2f) = %s exceeds max %s", attempt, jitter, got, maxBackoff)
			}
		}
	}
	if got := backoffDelay(0, 0); got != 800*time.Millisecond {
		t.Fatalf("minimum jitter delay = %s, want 800ms", got)
	}
	if got := backoffDelay(0, 1); got != time.Second {
		t.Fatalf("maximum jitter delay = %s, want 1s", got)
	}
	if got := backoffDelay(0, -5); got != 800*time.Millisecond {
		t.Fatalf("negative jitter delay = %s", got)
	}
	if got := backoffDelay(6, 99); got != 30*time.Second {
		t.Fatalf("clamped max delay = %s, want 30s", got)
	}
}

func TestSleepCtx(t *testing.T) {
	if !sleepCtx(context.Background(), 5*time.Millisecond) {
		t.Fatal("sleepCtx returned false for background context")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if sleepCtx(ctx, 5*time.Second) {
		t.Fatal("sleepCtx returned true for canceled context")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("canceled sleepCtx took %s", elapsed)
	}
}

func TestPermanentErrorDetection(t *testing.T) {
	if IsPermanent(errors.New("network")) {
		t.Fatal("plain error classified permanent")
	}
	base := errors.New("auth failed")
	perm := permanent(base)
	if !IsPermanent(perm) {
		t.Fatal("permanent error not detected")
	}
	wrapped := fmt.Errorf("outer: %w", perm)
	if !IsPermanent(wrapped) {
		t.Fatal("wrapped permanent error not detected")
	}
	if !errors.Is(wrapped, base) {
		t.Fatal("permanent error lost unwrap chain")
	}
	pe := &PermanentError{Err: base}
	if IsPermanent(pe) != true || pe.Error() != "auth failed" {
		t.Fatal("PermanentError behavior mismatch")
	}
}
