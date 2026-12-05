package main

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/lidofinance/tee-signer/platform"
)

// A start whose clock has no time on the time values in force. StartConfig
// switches the clock to the values in force, and WaitClock waits for time
// on them before the shares load. If approvers put in force values the NTS
// servers cannot meet (a bound below what they reach, NTS where NTS-KE is
// blocked, time_servers without the ones a quorum needs), no restart ever
// gets that time, and a runner that exits there never takes the update
// that undoes the values (rv-7q3.15). The config updates take that update
// on the coarse clock (server.Updates.readTime), and the server lets its
// sender in on the coarse clock (server.stillValid). So a runner whose
// coarse clock bounds its error starts without its shares: it serves
// HEALTH, IDENTITY, ATTEST, PUBLIC_KEYS and CONFIG_UPDATE, signs and
// imports nothing (server.Server.NoClockAtStart), and exits once the clock
// has time again, so the restart loads the shares on time it trusts.
// Without a coarse window the start fails as before: the runner could not
// take an update either.

// coarseWindow is the NTS clock's coarse reading with its error bound
// (clock.NTS.CoarseWindow).
type coarseWindow interface {
	CoarseWindow() (earliest, latest time.Time, err error)
}

// startWithoutClock decides a start whose WaitClock failed with waitErr.
// It returns why the runner starts without its shares, for the refusals
// (server.Server.NoClockAtStart), or waitErr when the clock has no coarse
// window either.
func startWithoutClock(c platform.Clock, waitErr error, log *slog.Logger) (string, error) {
	w, ok := c.(coarseWindow)
	if !ok {
		return "", waitErr
	}
	early, late, err := w.CoarseWindow()
	if err != nil {
		return "", fmt.Errorf("%w; coarse clock: %w", waitErr, err)
	}
	log.Error("config: no clock time on the time values in force; the runner starts without its shares, takes config updates on the coarse clock, signs and imports nothing, and exits once the clock has time again so that its restart loads the shares",
		"err", waitErr, "coarse_earliest", early.UTC().Format(time.RFC3339), "coarse_latest", late.UTC().Format(time.RFC3339))
	return fmt.Sprintf("the runner started without clock time on the time values in force (%v), so it loaded no share; it takes config updates only, and restarts once the clock has time", waitErr), nil
}

// startLoads is what a start does with the shares and the marks: it loads
// the shares when the image check lets it (load) and raises marks with a
// mark log (markOn), and does neither when it started without clock time
// (noClock, startWithoutClock).
func startLoads(load, markOn bool, noClock string) (loadShares, raiseMarks bool) {
	return load && noClock == "", markOn && noClock == ""
}

// clockBack reads c every interval and reports true once it has time,
// false when ctx ends first.
func clockBack(ctx context.Context, c platform.Clock, every time.Duration) bool {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-tick.C:
		}
		if _, err := c.Now(); err == nil {
			return true
		}
	}
}
