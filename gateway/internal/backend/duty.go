package backend

import (
	"context"

	"github.com/lidofinance/tee-signer/web3signer-api/signing"
)

// class is the line a request waits in for a connection to a signer
// (node.acquire): a free connection goes to the urgent line first.
type class int

const (
	classNormal class = iota
	classUrgent
	numClasses
)

// String is the class in the metrics (metrics.Classes).
func (c class) String() string {
	if c == classUrgent {
		return "urgent"
	}

	return "normal"
}

// urgentRun is how many urgent requests in a row take a connection while
// a normal one waits. The next connection then goes to the normal line,
// so a normal request at the head of its line waits for at most urgentRun
// urgent ones, and the urgent line keeps urgentRun of every urgentRun+1
// connections under a burst of both.
const urgentRun = 8

// classes gives every request type its class. A type is urgent when its
// signature is due at a point of the slot (consensus-specs validator.md)
// and the validator sends few of them per slot. A type that is not here
// is normal; the test fails for a type of web3signer-api/signing that is
// missing.
var classes = map[string]class{
	// Due at the start of the slot; a late block is orphaned.
	signing.TypeBlockV2: classUrgent,
	// Goes into the block, so it has the block's deadline.
	signing.TypeRandaoReveal: classUrgent,
	// Due a third into the slot (a quarter from Gloas); a late one loses
	// its reward.
	signing.TypeAttestation: classUrgent,
	// Due with the attestations; a validator has few sync committee seats.
	signing.TypeSyncCommitteeMessage: classUrgent,
	// Due two thirds into the slot (half from Gloas); few validators of a
	// committee aggregate, and a late aggregate is not included.
	signing.TypeAggregateAndProof:   classUrgent,
	signing.TypeAggregateAndProofV2: classUrgent,
	// Due with the aggregates; at most a few per slot.
	signing.TypeSyncCommitteeContributionAndProof: classUrgent,
	// The PTC vote, due three quarters into the slot.
	signing.TypePayloadAttestationMessage: classUrgent,
	signing.TypePayloadAttestation:        classUrgent,
	// The proposer reveals its payload in its own slot.
	signing.TypeExecutionPayloadEnvelope: classUrgent,
	// One per proposal, for the builder call the block waits for.
	signing.TypeBuilderRequestAuth: classUrgent,
	// Several clients sign it inside the slot it is for, some before
	// that slot's other duties start; a validator has few sync committee
	// seats, so they are few per slot.
	signing.TypeSyncCommitteeSelectionProof: classUrgent,

	// Needed for the aggregate, two thirds into the slot. Some clients
	// sign them ahead and some in the slot, one per attesting key, so
	// they are the big burst that must not stand before the attestations.
	signing.TypeAggregationSlot: classNormal,
	// Once per epoch and key, with no deadline in the slot.
	signing.TypeValidatorRegistration: classNormal,
	// Published ahead of the proposal epoch.
	signing.TypeProposerPreferences: classNormal,
	// Refused before any signer is asked.
	signing.TypeVoluntaryExit:       classNormal,
	signing.TypeExecutionPayloadBid: classNormal,
}

// classOf is the class of the request type typ, as the gateway parsed it.
func classOf(typ string) class { return classes[typ] }

type classKey struct{}

// withClass marks the calls under ctx with c.
func withClass(ctx context.Context, c class) context.Context {
	return context.WithValue(ctx, classKey{}, c)
}

// classFrom is the class withClass set, classNormal without one.
func classFrom(ctx context.Context) class {
	c, _ := ctx.Value(classKey{}).(class)

	return c
}
