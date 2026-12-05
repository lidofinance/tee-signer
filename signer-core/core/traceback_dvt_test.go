//go:build dvt && unix

package core_test

func init() {
	tracebackWorkers = append(tracebackWorkers, tracebackWorker{"core.(*Signer).AddValidatorGroup", func(sec *[32]byte) {
		s, pk := tracebackSigner(sec)
		for {
			_, _ = s.AddValidatorGroup(pk, sec, 7, nil, pk) // a duplicate after the first
		}
	}})
}
