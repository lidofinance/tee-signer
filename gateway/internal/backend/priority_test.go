package backend

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/attestantio/go-eth2-client/spec/phase0"

	"github.com/lidofinance/tee-signer/gateway/internal/certreload"
	"github.com/lidofinance/tee-signer/gateway/internal/metrics"
	proto "github.com/lidofinance/tee-signer/signer-protocol"
	"github.com/lidofinance/tee-signer/web3signer-api/signing"
)

// These tests check which waiting request gets a free connection.

// lineConn is a client that reports its key list and health calls to
// started.
type lineConn struct{ started chan string }

func (c *lineConn) PublicKeys(context.Context) ([]proto.ValidatorKey, error) {
	c.started <- "keys"

	return nil, nil
}

func (c *lineConn) Health(context.Context) (*proto.Health, error) {
	c.started <- "health"

	return &proto.Health{}, nil
}

func (c *lineConn) Sign(context.Context, proto.SignRequest) (proto.Signature, error) {
	return proto.Signature{}, nil
}

func (c *lineConn) Close() error { return nil }

// line drives requests on one pool. Each request sends its name to
// started when it gets a connection and holds the connection until it
// reads from step. ctx ends with the test, so a request that never gets a
// connection fails the test and does not hold it up.
type line struct {
	t       *testing.T
	n       *node
	m       *metrics.Gateway
	ctx     context.Context
	started chan string
	step    chan struct{}
	wg      sync.WaitGroup
	mu      sync.Mutex
	errs    map[string]error
}

func newLine(t *testing.T, n *node) *line {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	l := &line{t: t, n: n, m: n.pc.m, ctx: ctx, started: make(chan string, 256), step: make(chan struct{}), errs: map[string]error{}}
	t.Cleanup(func() {
		cancel()
		close(l.step)
		done := make(chan struct{})
		go func() {
			l.wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("requests of the line still run after the test")
		}
	})

	return l
}

// linePool is a pool of size connections named s1, and its line.
func linePool(t *testing.T, size int) *line {
	t.Helper()
	started := make(chan string, 256)
	n, err := newPool("fake", poolConfig{size: size, name: "s1", m: metrics.New()},
		func(*certreload.Pair) (runner, error) { return &lineConn{started: started}, nil })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() })
	l := newLine(t, n)
	l.started = started

	return l
}

func (l *line) waiting(c class) int { return int(l.m.SignerWaiting.Value(l.n.pc.name, c.String())) }

// run starts the request name of class c under ctx.
func (l *line) run(ctx context.Context, name string, c class) {
	l.wg.Go(func() {
		err := l.n.do(withClass(ctx, c), func(r runner) error {
			if fc, ok := r.(*fakeConn); ok {
				name += "@" + strconv.FormatUint(fc.pair.Gen(), 10)
			}
			l.started <- name
			<-l.step

			return nil
		})
		l.mu.Lock()
		l.errs[strings.Split(name, "@")[0]] = err
		l.mu.Unlock()
	})
}

// hold takes k connections with requests that keep them.
func (l *line) hold(k int) {
	l.t.Helper()
	for i := range k {
		l.run(l.ctx, fmt.Sprintf("H%d", i+1), classUrgent)
		l.next(false)
	}
}

// wait adds the request name to the line of class c and returns once it
// waits there.
func (l *line) wait(ctx context.Context, name string, c class) {
	l.t.Helper()
	want := l.waiting(c) + 1
	l.run(ctx, name, c)
	waitFor(l.t, name+" in the "+c.String()+" line", 30*time.Second, func() bool { return l.waiting(c) == want })
}

// waitAll adds count requests of class c, named prefix1 and up.
func (l *line) waitAll(prefix string, count int, c class) {
	l.t.Helper()
	for i := range count {
		l.wait(l.ctx, fmt.Sprintf("%s%d", prefix, i+1), c)
	}
}

// next returns the name of the next request that gets a connection,
// after the end of one that holds one if free is set.
func (l *line) next(free bool) string {
	l.t.Helper()
	if free {
		l.step <- struct{}{}
	}
	select {
	case name := <-l.started:
		return name
	case <-time.After(30 * time.Second):
		l.t.Fatal("no request got a connection")

		return ""
	}
}

// order frees a connection count times and returns the requests that got
// them, in order.
func (l *line) order(count int) string {
	l.t.Helper()
	var got []string
	for range count {
		got = append(got, l.next(true))
	}

	return strings.Join(got, " ")
}

// none fails if a request gets a connection within d.
func (l *line) none(d time.Duration) {
	l.t.Helper()
	select {
	case name := <-l.started:
		l.t.Fatalf("%s got a connection", name)
	case <-time.After(d):
	}
}

func (l *line) err(name string) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.errs[name]
}

func (n *node) idleSlots() int {
	n.mu.Lock()
	defer n.mu.Unlock()

	return len(n.idle)
}

func seq(prefix string, from, to int) string {
	var s []string
	for i := from; i <= to; i++ {
		s = append(s, fmt.Sprintf("%s%d", prefix, i))
	}

	return strings.Join(s, " ")
}

// A free connection goes to the oldest urgent request, and to the oldest
// normal one only when no urgent one waits, with one connection and with
// several.
func TestUrgentRequestsGoFirst(t *testing.T) {
	for _, size := range []int{1, 3} {
		t.Run(fmt.Sprintf("%d connections", size), func(t *testing.T) {
			l := linePool(t, size)
			l.hold(size)
			l.waitAll("N", 4, classNormal)
			l.waitAll("U", 4, classUrgent)
			if got, want := l.order(8), seq("U", 1, 4)+" "+seq("N", 1, 4); got != want {
				t.Fatalf("order %s, want %s", got, want)
			}
		})
	}
}

// A normal request that waits gets the connection after urgentRun urgent
// ones in a row, however many urgent ones wait.
func TestNormalRequestsDoNotStarve(t *testing.T) {
	for _, size := range []int{1, 3} {
		t.Run(fmt.Sprintf("%d connections", size), func(t *testing.T) {
			l := linePool(t, size)
			l.hold(size)
			l.waitAll("N", 2, classNormal)
			l.waitAll("U", 2*urgentRun+3, classUrgent)
			want := seq("U", 1, urgentRun) + " N1 " + seq("U", urgentRun+1, 2*urgentRun) + " N2 " +
				seq("U", 2*urgentRun+1, 2*urgentRun+3)
			if got := l.order(2*urgentRun + 5); got != want {
				t.Fatalf("order %s, want %s", got, want)
			}
		})
	}
}

// The run of urgent requests counts only while a normal one waits: urgent
// requests served before it came do not shorten it.
func TestUrgentRunStartsWithTheNormalRequest(t *testing.T) {
	l := linePool(t, 1)
	l.hold(1)
	l.waitAll("U", urgentRun+2, classUrgent)
	if got, want := l.order(3), seq("U", 1, 3); got != want {
		t.Fatalf("order %s, want %s", got, want)
	}
	l.waitAll("N", 1, classNormal)
	want := seq("U", 4, urgentRun+2) + " N1"
	if got := l.order(urgentRun); got != want {
		t.Fatalf("order %s, want %s", got, want)
	}
}

// The README and the metrics advice name the run of 8.
func TestUrgentRunIsEight(t *testing.T) {
	if urgentRun != 8 {
		t.Fatalf("urgentRun is %d; the README says 8", urgentRun)
	}
}

// The run ends when the normal request it passed leaves the line: a
// normal request that comes later waits for a whole run again. The first
// case ends the run while urgent requests still wait, the second with an
// urgent grant while no normal one waits, the third with an idle pool.
func TestUrgentRunEndsWhenTheNormalLineEmpties(t *testing.T) {
	for _, c := range []struct {
		name string
		// grants is how many more urgent requests get the connection
		// after N1 left and before N2 comes.
		grants int
		idle   bool
	}{{"while urgent requests wait", 0, false}, {"after an urgent grant", 1, false}, {"after an idle pool", 0, true}} {
		t.Run(c.name, func(t *testing.T) {
			l := linePool(t, 1)
			l.hold(1)
			ctx, cancel := context.WithCancel(l.ctx)
			l.wait(ctx, "N1", classNormal)
			l.waitAll("U", 3, classUrgent)
			if got, want := l.order(3), seq("U", 1, 3); got != want {
				t.Fatalf("order %s, want %s", got, want)
			}
			cancel()
			waitFor(t, "N1 out of the line", 30*time.Second, func() bool { return l.waiting(classNormal) == 0 })
			if c.idle {
				l.step <- struct{}{}
				waitFor(t, "the connection idle", 30*time.Second, func() bool { return l.n.idleSlots() == 1 })
				l.run(l.ctx, "H9", classUrgent)
				l.next(false)
			}
			for i := range urgentRun + c.grants {
				l.wait(l.ctx, fmt.Sprintf("V%d", i+1), classUrgent)
			}
			if c.grants > 0 {
				if got, want := l.order(c.grants), seq("V", 1, c.grants); got != want {
					t.Fatalf("order %s, want %s", got, want)
				}
			}
			l.wait(l.ctx, "N2", classNormal)
			want := seq("V", c.grants+1, c.grants+urgentRun) + " N2"
			if got := l.order(urgentRun + 1); got != want {
				t.Fatalf("order %s, want %s", got, want)
			}
		})
	}
}

// A normal request whose deadline passes just as it gets the connection
// gives it back, and the turn of the normal line stays: the connection
// goes to the next normal request, not to urgentRun more urgent ones.
// With no other normal request the run ends, and a later one waits for a
// whole run.
func TestNormalTurnStaysWhenItsRequestGivesTheConnectionBack(t *testing.T) {
	for _, second := range []bool{true, false} {
		t.Run(fmt.Sprintf("second normal request %v", second), func(t *testing.T) {
			l := linePool(t, 2)
			// The test holds both connections itself, so it can hand one
			// out under the pool's lock.
			a, err := l.n.take(l.ctx, classUrgent)
			if err != nil {
				t.Fatal(err)
			}
			b, err := l.n.take(l.ctx, classUrgent)
			if err != nil {
				t.Fatal(err)
			}
			ctx := newDeadlineCtx(t, l.ctx)
			l.wait(ctx, "N1", classNormal)
			if second {
				l.wait(l.ctx, "N2", classNormal)
			}
			l.waitAll("U", 2*urgentRun+1, classUrgent)
			l.n.release(a)
			got := l.next(false) + " " + l.order(urgentRun-1)
			if want := seq("U", 1, urgentRun); got != want {
				t.Fatalf("order %s, want %s", got, want)
			}
			// N1's deadline passes, and N1 waits for the lock to leave
			// the line. The connection b reaches it first.
			l.n.mu.Lock()
			ctx.pass()
			time.Sleep(50 * time.Millisecond)
			l.n.giveLocked(b)
			l.n.mu.Unlock()
			want := "U9"
			if second {
				want = "N2"
			}
			switch got := l.next(false); got {
			case want:
			case "N1":
				t.Skip("N1 took the connection before it saw its deadline")
			default:
				t.Fatalf("%s got the connection N1 gave back, want %s", got, want)
			}
			waitFor(t, "N1 to return", 30*time.Second, func() bool { return l.err("N1") != nil })
			if second {
				return
			}
			// U10 to U17 wait. N3 comes now and goes after all 8.
			l.wait(l.ctx, "N3", classNormal)
			if got, want := l.order(urgentRun+1), seq("U", 10, urgentRun+9)+" N3"; got != want {
				t.Fatalf("order %s, want %s", got, want)
			}
		})
	}
}

// A normal request that got the connection because no urgent one waited
// had no turn to keep: when it gives the connection back, an urgent
// request that came meanwhile gets it, not the next normal one.
func TestGivenBackConnectionGoesToAnUrgentRequestWithoutATurn(t *testing.T) {
	l := linePool(t, 2)
	a, err := l.n.take(l.ctx, classUrgent)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.n.take(l.ctx, classUrgent); err != nil {
		t.Fatal(err)
	}
	ctx := newDeadlineCtx(t, l.ctx)
	l.wait(ctx, "N1", classNormal)
	l.wait(l.ctx, "N2", classNormal)
	// N1's deadline passes and N1 waits for the lock. It gets the
	// connection with no urgent request in line; one joins before N1
	// gives the connection back.
	urgent := &waiter{got: make(chan *slot, 1)}
	l.n.mu.Lock()
	ctx.pass()
	time.Sleep(50 * time.Millisecond)
	l.n.giveLocked(a)
	l.n.lines[classUrgent].PushBack(urgent)
	l.n.mu.Unlock()
	select {
	case s := <-urgent.got:
		l.n.release(s)
	case name := <-l.started:
		if name == "N1" {
			t.Skip("N1 took the connection before it saw its deadline")
		}
		t.Fatalf("%s got the connection N1 gave back, want the urgent request", name)
	case <-time.After(30 * time.Second):
		t.Fatal("no request got the connection N1 gave back")
	}
	if got := l.next(false); got != "N2" {
		t.Fatalf("%s got the connection after the urgent request, want N2", got)
	}
}

// Key list calls go in the urgent line: a burst of normal requests must
// not hold them back until keys age out of the list.
func TestKeyListCallsAreUrgent(t *testing.T) {
	l := linePool(t, 1)
	l.hold(1)
	l.waitAll("N", 2, classNormal)
	done := make(chan error, 2)
	go func() { _, err := l.n.PublicKeys(context.Background()); done <- err }()
	waitFor(t, "PUBLIC_KEYS in the urgent line", 30*time.Second, func() bool { return l.waiting(classUrgent) == 1 })
	go func() { _, err := l.n.Health(context.Background()); done <- err }()
	waitFor(t, "HEALTH in the urgent line", 30*time.Second, func() bool { return l.waiting(classUrgent) == 2 })
	got := []string{l.next(true), l.next(false), l.next(false)}
	if want := "keys health N1"; strings.Join(got, " ") != want {
		t.Fatalf("order %s, want %s", strings.Join(got, " "), want)
	}
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
}

// A request cancelled while it waits leaves the line at once and takes no
// connection: the next one goes to the request behind it.
func TestCancelWhileWaiting(t *testing.T) {
	l := linePool(t, 1)
	l.hold(1)
	l.wait(l.ctx, "N1", classNormal)
	ctx, cancel := context.WithCancel(l.ctx)
	l.wait(ctx, "U1", classUrgent)
	l.wait(l.ctx, "U2", classUrgent)
	cancel()
	waitFor(t, "U1 out of the line", 30*time.Second, func() bool { return l.waiting(classUrgent) == 1 })
	waitFor(t, "U1 to return", 30*time.Second, func() bool { return l.err("U1") != nil })
	if err := l.err("U1"); !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "no idle connection") {
		t.Fatalf("U1: %v", err)
	}
	l.none(20 * time.Millisecond)
	if got, want := l.order(2), "U2 N1"; got != want {
		t.Fatalf("order %s, want %s", got, want)
	}
	l.step <- struct{}{}
	waitFor(t, "the connection idle again", 30*time.Second, func() bool { return l.n.idleSlots() == 1 })
	expectMetric(t, "urgent waiting", float64(l.waiting(classUrgent)), 0)
	expectMetric(t, "normal waiting", float64(l.waiting(classNormal)), 0)
}

// deadlineCtx is a context whose deadline passes when the test says so,
// so no test waits on a short timer.
type deadlineCtx struct {
	context.Context
	done chan struct{}
	once sync.Once
}

func newDeadlineCtx(t *testing.T, parent context.Context) *deadlineCtx {
	c := &deadlineCtx{Context: parent, done: make(chan struct{})}
	t.Cleanup(c.pass)

	return c
}

// pass ends the context with context.DeadlineExceeded.
func (c *deadlineCtx) pass() { c.once.Do(func() { close(c.done) }) }

func (c *deadlineCtx) Done() <-chan struct{} { return c.done }

func (c *deadlineCtx) Err() error {
	select {
	case <-c.done:
		return context.DeadlineExceeded
	default:
		return nil
	}
}

// A request whose deadline ends while it waits fails with the deadline,
// counts as a timeout and in the wait histogram, and takes no connection.
func TestTimeoutWhileWaiting(t *testing.T) {
	l := linePool(t, 1)
	l.hold(1)
	waits := l.m.SignerWait.Count("s1", "normal")
	ctx := newDeadlineCtx(t, l.ctx)
	l.wait(ctx, "N1", classNormal)
	l.wait(l.ctx, "N2", classNormal)
	ctx.pass()
	waitFor(t, "N1 out of the line", 30*time.Second, func() bool { return l.waiting(classNormal) == 1 })
	waitFor(t, "N1 to return", 30*time.Second, func() bool { return l.err("N1") != nil })
	if err := l.err("N1"); !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "no idle connection") {
		t.Fatalf("N1: %v", err)
	}
	expectMetric(t, "timeouts", l.m.SignerRequests.Value("s1", "timeout"), 1)
	expectMetric(t, "normal waiting", float64(l.waiting(classNormal)), 1)
	if got := l.m.SignerWait.Count("s1", "normal"); got != waits+1 {
		t.Fatalf("%d waits in the histogram, want %d", got, waits+1)
	}
	if got := l.order(1); got != "N2" {
		t.Fatalf("%s got the connection, want N2", got)
	}
	l.step <- struct{}{}
	waitFor(t, "the connection idle again", 30*time.Second, func() bool { return l.n.idleSlots() == 1 })
	if got := l.m.SignerWait.Count("s1", "normal"); got != waits+2 {
		t.Fatalf("%d waits in the histogram, want %d", got, waits+2)
	}
}

// countConn fails the test's count when two calls share it.
type countConn struct {
	lineConn
	in atomic.Int32
}

// Many requests of both classes with random deadlines: no connection
// carries two requests at once, none is lost, and no request stays in a
// line.
func TestSlotAccountingUnderRandomCancels(t *testing.T) {
	const size, workers, rounds = 4, 48, 150
	m := metrics.New()
	n, err := newPool("fake", poolConfig{size: size, name: "s1", m: m},
		func(*certreload.Pair) (runner, error) { return &countConn{}, nil })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.Close() })
	var twice, inUse, most, ok, gaveUp atomic.Int32
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			rng := rand.New(rand.NewPCG(uint64(w), 7))
			for range rounds {
				ctx, cancel := context.WithTimeout(context.Background(), time.Duration(rng.IntN(400))*time.Microsecond)
				err := n.do(withClass(ctx, class(rng.IntN(int(numClasses)))), func(r runner) error {
					c := r.(*countConn)
					if !c.in.CompareAndSwap(0, 1) {
						twice.Add(1)
					}
					now := inUse.Add(1)
					for {
						if top := most.Load(); now <= top || most.CompareAndSwap(top, now) {
							break
						}
					}
					time.Sleep(time.Duration(rng.IntN(100)) * time.Microsecond)
					inUse.Add(-1)
					c.in.Store(0)

					return nil
				})
				cancel()
				if err == nil {
					ok.Add(1)
				} else {
					gaveUp.Add(1)
				}
			}
		})
	}
	wg.Wait()
	if twice.Load() != 0 || most.Load() > size {
		t.Fatalf("%d calls shared a connection, %d connections in use at once (pool of %d)", twice.Load(), most.Load(), size)
	}
	if ok.Load() == 0 || gaveUp.Load() == 0 {
		t.Fatalf("%d requests ran and %d gave up: the test needs both", ok.Load(), gaveUp.Load())
	}
	if got := n.idleSlots(); got != size {
		t.Fatalf("%d idle connections after the load, want %d", got, size)
	}
	n.mu.Lock()
	idle := slices.Clone(n.idle)
	n.mu.Unlock()
	slices.SortFunc(idle, func(a, b *slot) int { return strings.Compare(fmt.Sprintf("%p", a), fmt.Sprintf("%p", b)) })
	if len(slices.Compact(idle)) != size {
		t.Fatal("a connection is idle twice")
	}
	for _, c := range metrics.Classes {
		expectMetric(t, c+" waiting after the load", m.SignerWaiting.Value("s1", c), 0)
	}
	if got := m.SignerWait.Count("s1", "urgent") + m.SignerWait.Count("s1", "normal"); got != workers*rounds {
		t.Fatalf("%d waits in the histogram, want %d", got, workers*rounds)
	}
	// Every connection still takes a request.
	l := newLine(t, n)
	l.hold(size)
}

// A new client certificate while every connection is busy and requests
// of both classes wait: each connection moves when its request ends,
// before the next waiting request gets it, and no request fails.
func TestCertificateMoveWhileRequestsWait(t *testing.T) {
	ca := newTestCA(t)
	w, certPath, keyPath, _ := watched(t, ca, time.Now().Add(time.Hour))
	b := &poolBook{}
	n := newFakePool(t, w, 2, b)
	l := newLine(t, n)
	l.hold(2)
	l.waitAll("N", 2, classNormal)
	l.waitAll("U", 2, classUrgent)

	ca.writePair(t, certPath, keyPath, time.Now().Add(2*time.Hour))
	if !w.Poll() {
		t.Fatal("no swap")
	}
	var got []string
	for range 2 {
		// The new connection passed its check and waits for a place.
		waitFor(t, "the move to wait for a connection", 30*time.Second, func() bool {
			n.mu.Lock()
			defer n.mu.Unlock()

			return n.want != nil
		})
		got = append(got, l.next(true))
	}
	if want := "U1@2 U2@2"; strings.Join(got, " ") != want {
		t.Fatalf("after the move %s got the connections, want %s", strings.Join(got, " "), want)
	}
	waitFor(t, "every connection on the new pair", 30*time.Second, func() bool { return allOn(n.pairs(), 2) })
	if got, want := l.order(2), "N1@2 N2@2"; got != want {
		t.Fatalf("order %s, want %s", got, want)
	}
	l.step <- struct{}{}
	l.step <- struct{}{}
	waitFor(t, "both connections idle", 30*time.Second, func() bool { return n.idleSlots() == 2 })
	for _, name := range []string{"H1", "H2", "N1", "N2", "U1", "U2"} {
		if err := l.err(name); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed != 2 || b.closedBusy != 0 || b.minUsable < 2 {
		t.Fatalf("closed %d, closed under a request %d, fewest usable %d (want 2)", b.closed, b.closedBusy, b.minUsable)
	}
	expectMetric(t, "rotations", n.pc.m.SignerRotations.Value("fake", "ok"), 2)
}

// gatedRunner is a signer whose first SIGN waits for gate. It records
// the message kind of every SIGN in the order they came.
type gatedRunner struct {
	*fakeRunner
	gate  chan struct{}
	mu    sync.Mutex
	kinds []string
}

func (g *gatedRunner) Sign(ctx context.Context, req proto.SignRequest) (proto.Signature, error) {
	g.mu.Lock()
	g.kinds = append(g.kinds, req.Message.Kind().String())
	first := len(g.kinds) == 1
	g.mu.Unlock()
	if first {
		<-g.gate
	}

	return g.fakeRunner.Sign(ctx, req)
}

func (g *gatedRunner) seen() []string {
	g.mu.Lock()
	defer g.mu.Unlock()

	return slices.Clone(g.kinds)
}

func selectionProofJob(slot uint64) *signing.Job {
	return &signing.Job{Type: signing.TypeAggregationSlot, Method: signing.MethodGeneric, SigningRoot: testRoot,
		Typed: &signing.AggregationSlot{Slot: phase0.Slot(slot)}}
}

// A threshold request waits in the line of every signer that holds a
// share: on each pool the attestation passes the selection proofs that
// came before it, and the partial signatures still combine.
func TestFanOutClassOnEveryPool(t *testing.T) {
	k := splitKey(t, 2, 3)
	fakes := cluster([]*testKey{k}, 3)
	setRoot(fakes)
	m := metrics.New()
	gate := make(chan struct{})
	var open sync.Once
	openGate := func() { open.Do(func() { close(gate) }) }
	t.Cleanup(openGate)
	var gated []*gatedRunner
	var pools []runner
	for i, f := range fakes {
		g := &gatedRunner{fakeRunner: f, gate: gate}
		n, err := newPool("fake", poolConfig{size: 1, name: names(3)[i], m: m}, func(*certreload.Pair) (runner, error) { return g, nil })
		if err != nil {
			t.Fatal(err)
		}
		gated, pools = append(gated, g), append(pools, n)
	}
	s := newSigners(names(3), pools, 0, time.Minute, discard())
	s.m = m
	t.Cleanup(func() { s.Close() })
	if _, err := s.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	everyPool := func(what string, ok func(i int) bool) {
		t.Helper()
		waitFor(t, what, 30*time.Second, func() bool {
			for i := range gated {
				if !ok(i) {
					return false
				}
			}

			return true
		})
	}
	errs := make(chan error, 5)
	sign := func(job *signing.Job) {
		go func() {
			_, err := s.Sign(context.Background(), k.pk, job)
			errs <- err
		}()
	}
	sign(selectionProofJob(1))
	everyPool("the first selection proof on every signer", func(i int) bool { return len(gated[i].seen()) == 1 })
	for j := 1; j <= 3; j++ {
		sign(selectionProofJob(uint64(j + 1)))
		everyPool("a selection proof in every normal line", func(i int) bool {
			return m.SignerWaiting.Value(names(3)[i], "normal") == float64(j)
		})
	}
	sign(attestationJob())
	everyPool("the attestation in every urgent line", func(i int) bool { return m.SignerWaiting.Value(names(3)[i], "urgent") == 1 })
	openGate()
	for range 5 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	want := "selection_proof attestation selection_proof selection_proof selection_proof"
	everyPool("every request at every signer", func(i int) bool { return len(gated[i].seen()) == 5 })
	for i, g := range gated {
		if got := strings.Join(g.seen(), " "); got != want {
			t.Errorf("signer %d saw %s, want %s", i+1, got, want)
		}
	}
}

// requestTypes reads the Type constants of web3signer-api/signing from
// its source: every request type the server can parse.
func requestTypes(t *testing.T) []string {
	t.Helper()
	dir := filepath.Join("..", "..", "..", "web3signer-api", "signing")
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var types []string
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, e.Name()), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			gd, ok := d.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, sp := range gd.Specs {
				vs := sp.(*ast.ValueSpec)
				for i, name := range vs.Names {
					if !strings.HasPrefix(name.Name, "Type") || i >= len(vs.Values) {
						continue
					}
					lit, ok := vs.Values[i].(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						continue
					}
					v, err := strconv.Unquote(lit.Value)
					if err != nil {
						t.Fatal(err)
					}
					types = append(types, v)
				}
			}
		}
	}

	return types
}

// Every request type has a class, and the class it had when this test
// was written. A new Type constant in web3signer-api/signing fails the
// test until classes names it.
func TestEveryRequestTypeHasAClass(t *testing.T) {
	want := map[string]class{
		"BLOCK_V2":                              classUrgent,
		"RANDAO_REVEAL":                         classUrgent,
		"ATTESTATION":                           classUrgent,
		"SYNC_COMMITTEE_MESSAGE":                classUrgent,
		"AGGREGATE_AND_PROOF":                   classUrgent,
		"AGGREGATE_AND_PROOF_V2":                classUrgent,
		"SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF": classUrgent,
		"PAYLOAD_ATTESTATION_MESSAGE":           classUrgent,
		"PAYLOAD_ATTESTATION":                   classUrgent,
		"EXECUTION_PAYLOAD_ENVELOPE":            classUrgent,
		"BUILDER_REQUEST_AUTH":                  classUrgent,
		"SYNC_COMMITTEE_SELECTION_PROOF":        classUrgent,
		"AGGREGATION_SLOT":                      classNormal,
		"VALIDATOR_REGISTRATION":                classNormal,
		"PROPOSER_PREFERENCES":                  classNormal,
		"VOLUNTARY_EXIT":                        classNormal,
		"EXECUTION_PAYLOAD_BID":                 classNormal,
	}
	types := requestTypes(t)
	if len(types) < len(want) {
		t.Fatalf("found %d request types in web3signer-api/signing, want at least %d", len(types), len(want))
	}
	for _, typ := range types {
		c, ok := classes[typ]
		if !ok {
			t.Errorf("request type %s has no class", typ)

			continue
		}
		if w, ok := want[typ]; !ok || w != c {
			t.Errorf("request type %s is %s; this test does not expect that", typ, c)
		}
		if classOf(typ) != c {
			t.Errorf("classOf(%s) = %s, want %s", typ, classOf(typ), c)
		}
	}
	for typ := range classes {
		if !slices.Contains(types, typ) {
			t.Errorf("class for %s, which is no request type", typ)
		}
	}
	if classOf("NO_SUCH_TYPE") != classNormal || classFrom(context.Background()) != classNormal {
		t.Error("a request without a class is not normal")
	}
}
