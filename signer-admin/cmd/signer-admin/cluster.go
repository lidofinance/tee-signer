package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/lidofinance/tee-signer/attestation-verify/runnerclient"
	"github.com/lidofinance/tee-signer/attestation-verify/runnerclient/verify"
	"github.com/lidofinance/tee-signer/governance/runnerchain"
	"github.com/lidofinance/tee-signer/governance/setupwire"
	admincluster "github.com/lidofinance/tee-signer/signer-admin/cluster"
	cloud "github.com/lidofinance/tee-signer/signer-protocol"
)

// member is one signer of the cluster with its setup, decoded.
type member struct {
	name      string
	cloudPath string
	setup     *setupwire.Setup
	setupRaw  []byte
	setupHash [32]byte
	updates   string // the updates folder of its cluster.json
	// walked is the locked version the image check of memberConn reached
	// in the updates folder.
	walked uint64
}

type cluster struct {
	updates string // folder of the updates push keeps
	members []*member
}

// clusterFlags are the flags of the subcommands that talk to the signers.
type clusterFlags struct {
	path    *string
	only    *string
	timeout *time.Duration
}

func addClusterFlags(fs *flag.FlagSet) clusterFlags {
	return clusterFlags{
		path:    fs.String("cluster", "", "cluster.json: the cloud.json and the setup of each signer"),
		only:    fs.String("signers", "", "comma-separated names: work on these signers of the cluster only"),
		timeout: fs.Duration("timeout", 30*time.Second, "time allowed for each signer"),
	}
}

func (f clusterFlags) load() (*cluster, error) {
	if *f.path == "" {
		return nil, errors.New("-cluster is required")
	}
	var only []string
	if *f.only != "" {
		only = strings.Split(*f.only, ",")
	}
	return loadCluster(*f.path, only)
}

// readStrictJSON decodes a JSON file and refuses unknown fields and
// trailing data.
func readStrictJSON(path string, v any) error { return admincluster.ReadStrictJSON(path, v) }

// loadCluster reads cluster.json and the setup of each signer
// (admin/cluster.Load). only, if not empty, keeps the signers of these
// names.
func loadCluster(path string, only []string) (*cluster, error) {
	ac, err := admincluster.Load(path, only)
	if err != nil {
		return nil, err
	}
	c := &cluster{updates: ac.Updates}
	for _, m := range ac.Members {
		c.members = append(c.members, &member{name: m.Name, cloudPath: m.CloudPath, setup: m.Setup, setupRaw: m.SetupRaw, setupHash: m.SetupHash, updates: ac.Updates})
	}
	return c, nil
}

func cmpOr(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// loadConn reads a signer's cloud.json as runnerclient does.
func loadConn(path string) (*runnerclient.Connection, error) { return admincluster.LoadConn(path) }

// memberConn reads m's cloud.json and holds its attestation settings to
// m's setup and the updates folder (admin/cluster.CheckConn): the image
// pin must be on the approvers' list and the trust anchor the setup's.
// Every command that connects to a member of a cluster.json reads the
// file here.
func memberConn(m *member) (*runnerclient.Connection, error) {
	conn, err := loadConn(m.cloudPath)
	if err != nil {
		return nil, err
	}
	if m.walked, err = admincluster.CheckConn(conn, m.setup, m.updates, now()); err != nil {
		return nil, fmt.Errorf("%s: %w", m.cloudPath, err)
	}
	if _, err := os.Stat(m.updates); m.setup.Platform.Platform != setupwire.PlatformDev && errors.Is(err, os.ErrNotExist) {
		admincluster.WarnOnce(m.updates + " does not exist: the image check used the setup's own list")
	}
	return conn, nil
}

// signerState is what the tool reads of one signer.
type signerState struct {
	state  *cloud.SetupState
	health *cloud.Health
	// chain is the chain of the runner's build, from HEALTH's version. A
	// non-prod runner's governance times run in minutes; the connection
	// refuses one unless cloud.json sets allow_chain_build to its chain.
	chain runnerchain.Chain
}

// readState connects with conn (TLS, attestation, setup pins), asks for
// HEALTH, then reads the setup state of a fresh, verified IDENTITY
// (admin/cluster.ReadState).
func readState(ctx context.Context, m *member, conn *runnerclient.Connection, timeout time.Duration) (*signerState, *runnerclient.Client, error) {
	st, cl, err := admincluster.ReadState(ctx, &admincluster.Member{Name: m.name, SetupHash: m.setupHash}, conn, timeout)
	if err != nil {
		return nil, nil, err
	}
	// A runner further along than the folder means the image check used
	// an old list. The runner's word can only make this stricter, so it
	// is a warning.
	if v := st.State.Locked.Version; m.setup.Platform.Platform != setupwire.PlatformDev && v > m.walked {
		fprintf(os.Stderr, "warning: %s has locked version %d in force, the updates folder %s reaches version %d only: the image check used an older list; copy the missing signed updates there\n",
			m.name, v, m.updates, m.walked)
	}
	return &signerState{state: st.State, health: st.Health, chain: st.Chain}, cl, nil
}

// clusterLimits are the governance times of the signers' build, which the
// waits of updates and orders follow. Signers of two builds in one draft
// are refused.
func clusterLimits(c *cluster, states []*signerState) (runnerchain.Chain, runnerchain.Limits, error) {
	f := states[0].chain
	for i, st := range states {
		if st.chain != f {
			return "", runnerchain.Limits{}, fmt.Errorf("signer %s is a %s build and %s a %s build; draft for signers of one build (-signers)",
				c.members[0].name, f, c.members[i].name, st.chain)
		}
	}
	return f, f.Limits(), nil
}

// readAll reads the state of every member in turn. A member that fails
// has a nil state and its error.
func readAll(c *cluster, timeout time.Duration) ([]*signerState, []error) {
	states := make([]*signerState, len(c.members))
	errs := make([]error, len(c.members))
	for i, m := range c.members {
		conn, err := memberConn(m)
		if err != nil {
			errs[i] = err
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		st, cl, err := readState(ctx, m, conn, timeout)
		cancel()
		if err != nil {
			errs[i] = err
			continue
		}
		cl.Close()
		states[i] = st
	}
	return states, errs
}

// editCloudJSON rewrites the attestation section of a cloud.json with
// edit and keeps every other field (admin/cluster.EditCloudJSON).
func editCloudJSON(path string, edit func(att map[string]json.RawMessage) error) error {
	return admincluster.EditCloudJSON(path, edit)
}

// writeAtomic writes a file next to path and renames it over path.
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	return admincluster.WriteAtomic(path, data, mode)
}

// hex8 is the 8 hex digit fingerprint of a hash, as the dashboard shows it.
func hex8(h [32]byte) string { return hex.EncodeToString(h[:4]) }

// fullHex is a whole hash as 64 hex digits.
func fullHex(h [32]byte) string { return hex.EncodeToString(h[:]) }

// when writes Unix seconds as RFC 3339 UTC.
func when(sec uint64) string { return verify.UnixTime(sec) }

// left is the time from now to sec, or "due" when it has passed.
func left(sec uint64, t time.Time) string {
	n := uint64(max(t.Unix(), 0))
	if sec <= n {
		return "due"
	}
	d := time.Duration(min(sec-n, uint64(1<<62)/uint64(time.Second))) * time.Second
	return "in " + d.String()
}

// ref is one config group's version and hash.
type ref struct {
	version uint64
	hash    [32]byte
}

func (r ref) String() string { return fmt.Sprintf("v%d/%s", r.version, hex8(r.hash)) }

func groupOf(s *cloud.SetupState, g setupwire.Group) cloud.ConfigGroup {
	if g == setupwire.GroupLocked {
		return s.Locked
	}
	return s.Open
}

func activeRef(g cloud.ConfigGroup) ref { return ref{g.Version, g.Hash} }

func pendingRef(g cloud.ConfigGroup) ref { return ref{g.Pending.Version, g.Pending.Hash} }

var groups = []setupwire.Group{setupwire.GroupLocked, setupwire.GroupOpen}

// fprintf prints what a command says. A string or an error among args can
// be a value of a file or a signer's answer: it is printed on one line,
// with line feeds and other control characters escaped (plainText). The
// line feeds and tabs of the format stay, and those of an ownLines value.
// Whatever else the text holds gets its control characters escaped too.
func fprintf(w io.Writer, format string, args ...any) {
	safe := make([]any, len(args))
	for i, a := range args {
		switch v := a.(type) {
		case ownLines:
			safe[i] = string(v)
		case string:
			safe[i] = plainText(v, false)
		case error:
			safe[i] = plainText(v.Error(), false)
		default:
			safe[i] = a
		}
	}
	io.WriteString(w, plainText(fmt.Sprintf(format, safe...), true))
}

// sameCluster checks that b belongs to a's cluster (admin/cluster.SameCluster).
func sameCluster(a, b *member) error {
	return admincluster.SameCluster(&admincluster.Member{Name: a.name, Setup: a.setup}, &admincluster.Member{Name: b.name, Setup: b.setup})
}
