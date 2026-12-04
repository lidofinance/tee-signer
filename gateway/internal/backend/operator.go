package backend

import (
	"context"
	"errors"
	"fmt"
)

// operatorRunner is a runner that serves the SSV operator key of an
// ssv_share signer (runnerclient.Client and node do).
type operatorRunner interface {
	OperatorIdentity(ctx context.Context) ([]byte, error)
	OperatorSign(ctx context.Context, digest [32]byte) ([]byte, error)
}

var errNoOperator = errors.New("signer client has no operator key calls")

// OperatorIdentity is the SSV operator key (PKIX DER) of the gateway's
// signer. ssv_api runs with exactly one (config), so the key always comes
// from that signer; the runner answers it only under signing_mode =
// ssv_share.
func (s *Signers) OperatorIdentity(ctx context.Context) ([]byte, error) {
	return s.operator(ctx, func(ctx context.Context, o operatorRunner) ([]byte, error) {
		return o.OperatorIdentity(ctx)
	})
}

// OperatorSign signs digest, a SHA-256, with the operator key of the
// gateway's signer.
func (s *Signers) OperatorSign(ctx context.Context, digest [32]byte) ([]byte, error) {
	return s.operator(ctx, func(ctx context.Context, o operatorRunner) ([]byte, error) {
		return o.OperatorSign(ctx, digest)
	})
}

// operator makes call on the one signer.
func (s *Signers) operator(ctx context.Context, call func(context.Context, operatorRunner) ([]byte, error)) ([]byte, error) {
	if len(s.nodes) != 1 {
		return nil, fmt.Errorf("the SSV operator key needs exactly one signer, the gateway has %d", len(s.nodes))
	}
	o, ok := s.nodes[0].(operatorRunner)
	if !ok {
		return nil, fmt.Errorf("%s: %w", s.names[0], errNoOperator)
	}
	cctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	out, err := call(cctx, o)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", s.names[0], capDetail(err))
	}

	return out, nil
}
