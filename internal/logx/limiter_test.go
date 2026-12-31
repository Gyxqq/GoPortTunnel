package logx

import (
	"testing"
	"time"
)

func TestLimiterRateAndSuppression(t *testing.T) {
	l := NewLimiter(15*time.Millisecond, 2)
	if ok, sup := l.Allow("a"); !ok || sup != 0 {
		t.Fatalf("first Allow = %v %d, want true 0", ok, sup)
	}
	for range 4 {
		if ok, sup := l.Allow("a"); ok || sup != 0 {
			t.Fatalf("suppressed Allow = %v %d, want false 0", ok, sup)
		}
	}
	time.Sleep(25 * time.Millisecond)
	if ok, sup := l.Allow("a"); !ok || sup != 4 {
		t.Fatalf("after interval Allow = %v %d, want true 4", ok, sup)
	}
	if ok, _ := l.Allow("a"); ok {
		t.Fatal("second immediate Allow should be suppressed")
	}
}

func TestLimiterEntryBound(t *testing.T) {
	l := NewLimiter(time.Second, 2)
	if ok, _ := l.Allow("a"); !ok {
		t.Fatal("a should be allowed")
	}
	if ok, _ := l.Allow("b"); !ok {
		t.Fatal("b should be allowed")
	}
	if ok, _ := l.Allow("c"); ok {
		t.Fatal("c should be rejected because table is full")
	}
	time.Sleep(0) // keep liveness
}
