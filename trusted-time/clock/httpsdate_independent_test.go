package clock

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

// FetchIndependent hands the TLS state of the answer to Independent, which
// says whether the answer came from a party the cloud does not control; no
// Independent: never.
func TestHTTPSDateIndependent(t *testing.T) {
	s := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer s.Close()
	var got *tls.ConnectionState
	for _, want := range []bool{true, false} {
		h := &HTTPSDate{URL: s.URL + "/", Client: s.Client(), Independent: func(cs *tls.ConnectionState) bool { got = cs; return want }}
		_, indep, err := h.FetchIndependent(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if indep != want || got == nil || len(got.VerifiedChains) == 0 {
			t.Fatalf("independent %v (want %v), state %v", indep, want, got)
		}
	}
	h := &HTTPSDate{URL: s.URL + "/", Client: s.Client()}
	if _, indep, err := h.FetchIndependent(context.Background()); err != nil || indep {
		t.Fatalf("without Independent: %v, %v; want not independent", indep, err)
	}
}
