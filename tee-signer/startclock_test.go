package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"
)

// startTestClock is a trusted clock without NTS time until the test gives
// it back, with a coarse window unless coarseErr.
type startTestClock struct {
	mu        sync.Mutex
	nowErr    error
	coarseErr error
	reads     int
}

func (c *startTestClock) Now() (time.Time, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reads++
	return time.Now(), c.nowErr
}
func (c *startTestClock) Source() string { return "test-nts" }
func (c *startTestClock) Trusted() bool  { return true }
func (c *startTestClock) CoarseWindow() (time.Time, time.Time, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return time.Now().Add(-time.Minute), time.Now().Add(time.Minute), c.coarseErr
}

var errNoNTS = errors.New("config: no clock time on the time values in force after 90s")

// rv-7q3.15, at start: when WaitClock finds no time on the time values in
// force, a clock whose coarse reading bounds its error lets the runner
// start without its shares, so it can take the update that undoes those
// values. Without a coarse window the start fails as before.
func TestStartWithoutClockNeedsCoarseWindow(t *testing.T) {
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	why, err := startWithoutClock(&startTestClock{nowErr: errNoNTS}, errNoNTS, quiet)
	if err != nil || why == "" {
		t.Fatalf("with a coarse window: %q, %v; want a start without shares", why, err)
	}
	for name, c := range map[string]interface {
		Now() (time.Time, error)
		Source() string
		Trusted() bool
	}{
		"coarse window fails": &startTestClock{nowErr: errNoNTS, coarseErr: errors.New("no HTTPS-date quorum")},
		"no coarse window":    trustedClock{},
	} {
		if why, err := startWithoutClock(c, errNoNTS, quiet); !errors.Is(err, errNoNTS) || why != "" {
			t.Errorf("%s: %q, %v; want the start to fail with the WaitClock error", name, why, err)
		}
	}
}

// A runner that started without NTS time exits once the clock has time
// again, so its restart loads the shares; it stays up until then, and
// stops looking when its context ends.
func TestExitWhenClockBack(t *testing.T) {
	c := &startTestClock{nowErr: errNoNTS}
	done := make(chan bool, 1)
	go func() { done <- clockBack(context.Background(), c, time.Millisecond) }()
	for {
		c.mu.Lock()
		n := c.reads
		c.mu.Unlock()
		if n >= 3 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case <-done:
		t.Fatal("clockBack returned while the clock had no time")
	default:
	}
	c.mu.Lock()
	c.nowErr = nil
	c.mu.Unlock()
	if !<-done {
		t.Fatal("clockBack: false once the clock has time")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if clockBack(ctx, &startTestClock{nowErr: errNoNTS}, time.Millisecond) {
		t.Fatal("clockBack: true after its context ended")
	}
}

// A start without clock time loads no share and raises no mark, whatever
// the image check and the mark log allow; otherwise both follow them.
func TestStartWithoutClockLoadsNothing(t *testing.T) {
	for _, c := range []struct {
		load, markOn bool
		noClock      string
		shares, mark bool
	}{
		{true, true, "", true, true},
		{false, true, "", false, true},
		{true, false, "", true, false},
		{true, true, "no clock time", false, false},
		{false, false, "no clock time", false, false},
	} {
		shares, mark := startLoads(c.load, c.markOn, c.noClock)
		if shares != c.shares || mark != c.mark {
			t.Errorf("load %v, mark log %v, no clock %q: shares %v, marks %v; want %v, %v", c.load, c.markOn, c.noClock, shares, mark, c.shares, c.mark)
		}
	}
}
