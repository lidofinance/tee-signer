package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
)

// The ssv-signer API (ssvlabs/ssv ssvsigner/server.go) for an SSV node in
// remote signing mode. Shares enter the signers only under an
// approver-signed import order (signer-admin import -keyshares), never
// from the node, so an add imports nothing: it answers "duplicate" for a
// share the signers hold, which the node takes as added.
//
// For a share they do not hold it answers 503, and the node stops until
// an admin imports the share. The node leaves no other answer: it takes
// "imported" and "duplicate" only, stops on any other status ("error"
// too) as on a 5xx, drops the validator for good on a 422, and at each
// start refuses to run with a share that GET /v1/validators does not
// list, so "imported" for a share not held would fail there. Import a
// validator's shares before it is registered on the SSV network and the
// 503 never happens (signer-admin README, "SSV operators").
//
// A remove leaves the share in the signer, which has no removal. The
// status is still "deleted": the node takes no other but not_found and
// stops on one; the message says the share is kept.
// /v1/operator/encrypt and /decrypt are not served.

// Operator is the SSV operator key behind the gateway.
type Operator interface {
	// OperatorIdentity is the public key, PKIX DER.
	OperatorIdentity(ctx context.Context) ([]byte, error)
	// OperatorSign is the RSA PKCS #1 v1.5 signature over a SHA-256 digest.
	OperatorSign(ctx context.Context, digest [32]byte) ([]byte, error)
}

// WithSSV serves the ssv-signer API with the operator key of op.
func (s *Server) WithSSV(op Operator) *Server {
	s.ssv = op

	return s
}

func (s *Server) ssvRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/validators", s.publicKeys)
	mux.HandleFunc("POST /v1/validators", s.ssvAdd)
	mux.HandleFunc("DELETE /v1/validators", s.ssvRemove)
	mux.HandleFunc("POST /v1/validators/sign/{identifier}", func(w http.ResponseWriter, r *http.Request) {
		r.Header.Set("Accept", "application/json") // the node reads JSON
		s.sign(w, r)
	})
	mux.HandleFunc("GET /v1/operator/identity", s.ssvIdentity)
	mux.HandleFunc("POST /v1/operator/sign", s.ssvOperatorSign)
}

// keyStatus is one entry of the Web3Signer key manager answer that the
// SSV node reads for an add or a remove.
type keyStatus struct {
	Status  string `json:"status"`
	Message string `json:"message"`
}

// statuses is n entries of status.
func statuses(n int, status, message string) []keyStatus {
	out := make([]keyStatus, n)
	for i := range out {
		out[i] = keyStatus{Status: status, Message: message}
	}

	return out
}

func (s *Server) ssvAdd(w http.ResponseWriter, r *http.Request) {
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	var req struct {
		ShareKeys []struct {
			PubKey string `json:"PubKey"`
		} `json:"share_keys"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "failed to parse request: "+err.Error())
		return
	}
	missing, first := 0, ""
	for i, sk := range req.ShareKeys {
		pk, ok := parsePubkey(sk.PubKey)
		if !ok {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("share %d: bad share public key", i))
			return
		}
		if !s.signer.HasKey(r.Context(), pk) {
			if missing++; missing == 1 {
				first = "0x" + hex.EncodeToString(pk[:])
			}
		}
	}
	if missing > 0 {
		// The count and one key: a request names as many keys as it likes.
		s.log.Warn("the node adds shares the signer does not hold; import them before the validator is registered (signer-admin import -keyshares)",
			"missing", missing, "of", len(req.ShareKeys), "first", first)
		writeError(w, http.StatusServiceUnavailable,
			fmt.Sprintf("%d of %d shares are not in the TEE signer yet (the first: %s); import them with signer-admin", missing, len(req.ShareKeys), first))
		return
	}
	s.log.Info("shares held", "count", len(req.ShareKeys))
	writeJSON(w, http.StatusOK, map[string][]keyStatus{"data": statuses(len(req.ShareKeys), "duplicate", "the TEE signer holds this share")})
}

func (s *Server) ssvRemove(w http.ResponseWriter, r *http.Request) {
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	var req struct {
		Pubkeys []string `json:"pubkeys"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeError(w, http.StatusBadRequest, "failed to parse request: "+err.Error())
		return
	}
	s.log.Warn("the node removed shares; the signer keeps them, it has no removal", "count", len(req.Pubkeys))
	writeJSON(w, http.StatusOK, map[string][]keyStatus{"data": statuses(len(req.Pubkeys), "deleted", "kept in the TEE signer, which has no removal; removed from the SSV node only")})
}

func (s *Server) ssvIdentity(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), s.signTimeout)
	defer cancel()
	der, err := s.ssv.OperatorIdentity(ctx)
	if err != nil {
		s.log.Error("operator identity failed", "err", err.Error())
		writeError(w, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	// As ssv's rsaencryption.PublicKeyToBase64PEM: PKIX under PEM type "RSA PUBLIC KEY".
	w.Header().Set("Content-Type", contentTypeText)
	_, _ = io.WriteString(w, base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: der})))
}

func (s *Server) ssvOperatorSign(w http.ResponseWriter, r *http.Request) {
	body, ok := readBody(w, r)
	if !ok {
		return
	}
	if len(body) == 0 {
		writeError(w, http.StatusBadRequest, "request payload is empty")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.signTimeout)
	defer cancel()
	sig, err := s.ssv.OperatorSign(ctx, sha256.Sum256(body))
	if err != nil {
		s.log.Error("operator sign failed", "err", err.Error())
		writeError(w, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	w.Header().Set("Content-Type", contentTypeOctets)
	_, _ = w.Write(sig)
}
