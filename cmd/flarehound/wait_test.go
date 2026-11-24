package main

import (
	"context"
	"testing"
	"time"
)

func TestWaitUntilWallClock(t *testing.T) {
	// A time due while the host slept is in the past by the wall clock:
	// return at once instead of waiting out a running-time timer.
	if !waitUntil(context.Background(), time.Now().Add(-time.Hour)) {
		t.Fatal("past time must return true")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if waitUntil(ctx, time.Now().Add(time.Hour)) {
		t.Fatal("cancelled wait must return false")
	}
	start := time.Now()
	if !waitUntil(context.Background(), time.Now().Add(20*time.Millisecond)) || time.Since(start) < 20*time.Millisecond {
		t.Fatal("short wait")
	}
}
