package main

import "flag"

// The flags of proof-verify that exist in a test build only: this file is
// not part of the released program.
func init() {
	proofTestFlags = func(fs *flag.FlagSet) *bool {
		return fs.Bool("allow-dev", false, "tests only: accept the dev platform's unsigned document, which proves nothing")
	}
}
